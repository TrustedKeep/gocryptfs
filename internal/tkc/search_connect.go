package tkc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/build"
	"io"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/TrustedKeep/tkutils/v2/diskutil"
	"github.com/TrustedKeep/tkutils/v2/kmsclient"
	"github.com/TrustedKeep/tkutils/v2/model"
	"github.com/TrustedKeep/tkutils/v2/tlsutils"
	"github.com/rfjakob/gocryptfs/v2/internal/exitcodes"
	"github.com/rfjakob/gocryptfs/v2/internal/tlog"
)

var (
	_ DataKeyConnector = (*searchConnector)(nil)
	_ Heartbeater      = (*searchConnector)(nil)
)

// TrustedSearch ramdisk file names. lizard's connector writes these to a tmpfs before launching
// gocryptfs; the search connector reads them here.
const (
	searchRamdiskDefault = "/usr/local/trustedsearch/ramdisk"
	searchCertFile       = "gw.cert.pem"
	searchKeyFile        = "gw.key.pem"
	searchCAFile         = "gw.ca.pem"
	searchTokenFile      = "gw.token"
	searchHostsFile      = "gw.hosts.json"
)

// TrustedSearch KMS data-key routes. keep serves them under its /keepsvc prefix on the
// management port; the client authenticates with the ramdisk mTLS cert plus a tenant token.
const (
	searchKMSPort       = 7070
	searchGeneratePath  = "/keepsvc/tenantdatakey/generate"
	searchUnwrapPath    = "/keepsvc/tenantdatakey/unwrap"
	searchHeartbeatPath = "/keepsvc/tenantdatakey/heartbeat"
)

const searchHTTPTimeout = 10 * time.Second

// searchConnector is the -search client of the KEK data-key API. It talks to the TrustedSearch KMS
// (keep) directly, authenticating with a tenant token as well as its mTLS client cert, both read from
// the TrustedSearch ramdisk. Same generate/unwrap/heartbeat contract and per-call transit wrap as the
// gateway connector.
//
// keep scopes the KEK to the instance's identity on this route exactly as on the gateway's, and applies
// the same TKFS policy, so a filesystem reaches the same KEK whichever route it mounts through.
type searchConnector struct {
	nodeID   string
	identity instanceIdentity
	ramdisk  string // "" skips refresh, for a connector built without one

	// mu guards the material and what was built from it, which refresh swaps when lizard renews them.
	mu       sync.Mutex
	material searchMaterial
	token    string
	kmsHosts []string
	client   *http.Client
}

// searchMaterial is the ramdisk file set a client is built from.
type searchMaterial struct {
	cert, key, ca, token, hosts []byte
}

// newSearchConnector loads the ramdisk-provisioned material and builds the mTLS client. lizard
// writes the ramdisk before launching gocryptfs, so a missing or unusable file set at mount is fatal.
func newSearchConnector(nodeID string) *searchConnector {
	if nodeID == "" {
		tlog.Fatal.Printf("search connector: NodeID is required")
		os.Exit(exitcodes.Usage)
	}
	ramdisk := searchRamdiskDefault
	if _, err := os.Stat(ramdisk); err != nil {
		if goPath := build.Default.GOPATH; goPath != "" {
			ramdisk = fmt.Sprintf("%s/src/github.com/TrustedKeep/lizard/local/ramdisk", goPath)
			diskutil.EnsureDir(ramdisk)
		}
	}
	s := &searchConnector{nodeID: nodeID}
	if err := s.load(ramdisk); err != nil {
		tlog.Fatal.Printf("search connector: %v", err)
		os.Exit(exitcodes.Other)
	}
	return s
}

func (s *searchConnector) load(ramdisk string) error {
	m, err := readSearchMaterial(ramdisk)
	if err != nil {
		return err
	}
	client, token, hosts, err := m.build()
	if err != nil {
		return err
	}
	s.ramdisk = ramdisk
	s.set(m, client, token, hosts)
	tlog.Info.Printf("Loaded TrustedSearch mTLS material from %s (%d KMS hosts)", ramdisk, len(hosts))
	return nil
}

func readSearchMaterial(ramdisk string) (searchMaterial, error) {
	var m searchMaterial
	for _, f := range []struct {
		name, what string
		dst        *[]byte
	}{
		{searchCertFile, "search client cert", &m.cert},
		{searchKeyFile, "search client key", &m.key},
		{searchCAFile, "search CA", &m.ca},
		{searchTokenFile, "search tenant token", &m.token},
		{searchHostsFile, "search KMS hosts", &m.hosts},
	} {
		data, err := os.ReadFile(filepath.Join(ramdisk, f.name))
		if err != nil {
			return searchMaterial{}, fmt.Errorf("reading %s: %w", f.what, err)
		}
		*f.dst = data
	}
	return m, nil
}

func (m searchMaterial) equal(o searchMaterial) bool {
	return bytes.Equal(m.cert, o.cert) && bytes.Equal(m.key, o.key) && bytes.Equal(m.ca, o.ca) &&
		bytes.Equal(m.token, o.token) && bytes.Equal(m.hosts, o.hosts)
}

// build returns the client, token and hosts m yields. It refuses an empty CA, which would turn off
// server verification, and an empty token, which keep answers with the 403 that suspends a mount.
func (m searchMaterial) build() (*http.Client, string, []string, error) {
	if len(bytes.TrimSpace(m.ca)) == 0 {
		return nil, "", nil, fmt.Errorf("search CA is empty")
	}
	token := string(bytes.TrimSpace(m.token))
	if token == "" {
		return nil, "", nil, fmt.Errorf("search tenant token is empty")
	}
	var hosts []string
	if err := json.Unmarshal(m.hosts, &hosts); err != nil {
		return nil, "", nil, fmt.Errorf("parsing search KMS hosts: %w", err)
	}
	if len(hosts) == 0 {
		return nil, "", nil, fmt.Errorf("search KMS host list is empty")
	}
	tlsConfig, err := tlsutils.NewTLSConfigWithCert(m.key, m.cert, m.ca)
	if err != nil {
		return nil, "", nil, fmt.Errorf("building search TLS config: %w", err)
	}
	client := &http.Client{
		Timeout: searchHTTPTimeout,
		Transport: &http.Transport{
			MaxIdleConns:    1,
			MaxConnsPerHost: MaxConns,
			IdleConnTimeout: time.Minute,
			TLSClientConfig: tlsConfig,
		},
	}
	return client, token, hosts, nil
}

func (s *searchConnector) set(m searchMaterial, client *http.Client, token string, hosts []string) {
	s.mu.Lock()
	old := s.client
	s.material, s.client, s.token, s.kmsHosts = m, client, token, hosts
	s.mu.Unlock()
	if old != nil {
		old.CloseIdleConnections()
	}
}

// refresh rebuilds the client when lizard has rewritten the ramdisk, as it does on every cert and token
// renewal. Material that cannot be read or built, such as a file caught mid-write, keeps the current client.
func (s *searchConnector) refresh() {
	if s.ramdisk == "" {
		return
	}
	m, err := readSearchMaterial(s.ramdisk)
	if err == nil {
		s.mu.Lock()
		same := m.equal(s.material)
		s.mu.Unlock()
		if same {
			return
		}
		var client *http.Client
		var token string
		var hosts []string
		if client, token, hosts, err = m.build(); err == nil {
			s.set(m, client, token, hosts)
			tlog.Info.Printf("Reloaded TrustedSearch mTLS material from %s (%d KMS hosts)", s.ramdisk, len(hosts))
			return
		}
	}
	tlog.Warn.Printf("search connector: keeping the loaded credentials: %v", err)
}

// current returns the client, token and hosts to call with, after picking up any renewal.
func (s *searchConnector) current() (*http.Client, string, []string) {
	s.refresh()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.client, s.token, s.kmsHosts
}

// GenerateTKFSDataKey mints a fresh KMS-wrapped master key, returned transit-wrapped to a
// per-call ephemeral key and recovered in memory.
func (s *searchConnector) GenerateTKFSDataKey() (TKFSDataKey, error) {
	k, pubPEM, err := newTransport()
	if err != nil {
		return TKFSDataKey{}, fmt.Errorf("search generate: transport keygen: %w", err)
	}
	req := model.TKFSDataKeyGenerateRequest{
		NodeID:          s.nodeID,
		KekID:           s.identity.get(),
		TransportAlg:    uint16(transportKemType),
		TransportPubKey: pubPEM,
	}
	var out model.TKFSDataKeyGenerateResponse
	if err := s.post(searchGeneratePath, req, &out); err != nil {
		return TKFSDataKey{}, err
	}
	if out.KeyID == "" || len(out.Ciphertext) == 0 {
		return TKFSDataKey{}, fmt.Errorf("search generate: incomplete response (keyID=%q, ciphertext=%dB)", out.KeyID, len(out.Ciphertext))
	}
	if out.CreatedAt.IsZero() {
		return TKFSDataKey{}, fmt.Errorf("search generate: the key service did not stamp the data key's creation time")
	}
	dek, err := unwrapTransit(k, out.TransitWrappedKey)
	if err != nil {
		return TKFSDataKey{}, fmt.Errorf("search generate: %w", err)
	}
	// On a mint this is where the filesystem learns who it is; on a rotation the id is the one we sent.
	if err := s.identity.adopt(out.KeyID); err != nil {
		clear(dek)
		return TKFSDataKey{}, fmt.Errorf("search generate: %w", err)
	}
	return TKFSDataKey{KeyID: out.KeyID, Plaintext: dek, Ciphertext: out.Ciphertext, CreatedAt: out.CreatedAt}, nil
}

// UnwrapTKFSDataKey recovers the plaintext master key for a key-ring entry.
func (s *searchConnector) UnwrapTKFSDataKey(keyID string, ciphertext []byte) ([]byte, error) {
	if keyID == "" {
		return nil, fmt.Errorf("search unwrap: empty key id")
	}
	k, pubPEM, err := newTransport()
	if err != nil {
		return nil, fmt.Errorf("search unwrap: transport keygen: %w", err)
	}
	req := model.TKFSDataKeyUnwrapRequest{
		NodeID:          s.nodeID,
		KeyID:           keyID,
		Ciphertext:      ciphertext,
		TransportAlg:    uint16(transportKemType),
		TransportPubKey: pubPEM,
	}
	var out model.TKFSDataKeyUnwrapResponse
	if err := s.post(searchUnwrapPath, req, &out); err != nil {
		return nil, err
	}
	dek, err := unwrapTransit(k, out.TransitWrappedKey)
	if err != nil {
		return nil, fmt.Errorf("search unwrap: %w", err)
	}
	return dek, nil
}

func (s *searchConnector) Heartbeat(event model.TKFSHeartbeatEvent, keyIdx uint16, keyCreatedAt time.Time) (model.TKFSHeartbeatResponse, error) {
	req := model.TKFSHeartbeatRequest{
		NodeID:       s.nodeID,
		KekID:        s.identity.get(),
		KeyIdx:       keyIdx,
		KeyCreatedAt: keyCreatedAt,
		Event:        event,
	}
	var out model.TKFSHeartbeatResponse
	if err := s.post(searchHeartbeatPath, req, &out); err != nil {
		return model.TKFSHeartbeatResponse{}, err
	}
	return out, nil
}

// AdoptIdentity records the identity read out of this filesystem's key ring.
func (s *searchConnector) AdoptIdentity(id string) error {
	return s.identity.adopt(id)
}

// Close releases idle connections to the KMS.
func (s *searchConnector) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		s.client.CloseIdleConnections()
	}
	return nil
}

// keepRedirect returns the page keep points a caller to, "" if body is not a redirect. A sealed keep node
// answers every route it is not serving with 200 and a redirect, which would otherwise decode as an empty answer.
func keepRedirect(body []byte) string {
	var r struct {
		Redirect string `json:"redirect"`
	}
	if json.Unmarshal(body, &r) != nil {
		return ""
	}
	return r.Redirect
}

// post sends body as JSON to a KMS data-key route, trying the configured hosts in random order
// until one answers. Each request carries the tenant token in addition to the mTLS client cert.
// A 401/403 is returned immediately: another host will not fix an authorization failure. Anything else,
// including a 404/501 or a sealed node's redirect, falls through to the next host, since one keep node
// says nothing about the others; ErrNotImplemented is returned only when every host answered 404/501.
func (s *searchConnector) post(path string, body, out any) error {
	client, token, hosts := s.current()
	if client == nil {
		return fmt.Errorf("search client not initialized")
	}
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	var lastErr error
	// credErr is the first credential rejection seen. It is returned over lastErr, so whether this
	// instance was rejected does not depend on which host the random order happened to try last.
	var credErr error
	notImplemented := 0
	for _, idx := range rand.Perm(len(hosts)) {
		host := hosts[idx]
		url := fmt.Sprintf("https://%s:%d%s", host, searchKMSPort, path)
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(buf))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(kmsclient.HeaderTenantToken, token)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("search %s @ %s: %w", path, host, transportErr(err))
			if credErr == nil && CredentialsRejected(lastErr) {
				credErr = lastErr
			}
			continue
		}
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxGatewayResponseBytes))
		resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("search %s @ %s: reading response: %w", path, host, readErr)
			continue
		}
		switch {
		case resp.StatusCode == http.StatusForbidden:
			// A decision rather than an outage, same as the gateway: the caller must not
			// spend a retry budget on it.
			return fmt.Errorf("search %s: not authorized (HTTP 403): %w: %s", path, ErrDenied, bytes.TrimSpace(respBody))
		case resp.StatusCode == http.StatusUnauthorized:
			return fmt.Errorf("search %s: not authorized (HTTP 401): tenant token rejected: %w: %s", path, ErrUnauthenticated, bytes.TrimSpace(respBody))
		case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNotImplemented:
			// A route this host does not serve; another may.
			notImplemented++
			lastErr = fmt.Errorf("search %s @ %s: HTTP %d: %s", path, host, resp.StatusCode, bytes.TrimSpace(respBody))
			continue
		case resp.StatusCode < 200 || resp.StatusCode >= 300:
			lastErr = fmt.Errorf("search %s @ %s: HTTP %d: %s", path, host, resp.StatusCode, bytes.TrimSpace(respBody))
			continue
		}
		if page := keepRedirect(respBody); page != "" {
			lastErr = fmt.Errorf("search %s @ %s: keep redirected to %s instead of answering; it may be sealed", path, host, page)
			continue
		}
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("search %s: decoding response: %w", path, err)
		}
		return nil
	}
	if credErr != nil {
		return credErr
	}
	if notImplemented == len(hosts) {
		return fmt.Errorf("%w: %v", ErrNotImplemented, lastErr)
	}
	return lastErr
}
