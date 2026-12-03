package tkc

// TKFS data-key API. Every data key is wrapped under the instance's one KEK and comes back to TKFS
// wrapped again to a per-call transport key; the search route serves the same calls under
// /keepsvc/tenantdatakey.
//
//	generate   POST .../tkfsdatakey/generate   -> {KeyID, Ciphertext, TransitWrappedKey, CreatedAt}
//	unwrap     POST .../tkfsdatakey/unwrap     -> {TransitWrappedKey}
//	heartbeat  POST .../tkfsdatakey/heartbeat  -> {Command}

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/TrustedKeep/tkutils/v2/model"
)

// tkfsDataKeyLength is the size of the master key the gateway wraps: a 32-byte AES-256 key
// from which the EME (filename) and content keys are HKDF-derived.
const tkfsDataKeyLength = 32

// TKFSDataKey is the result of a generate operation.
type TKFSDataKey struct {
	// KeyID names the KEK this key was wrapped under — the instance's one KEK, so the same value on
	// every generate, and also the instance's identity. It is persisted in the ring and passed back on
	// unwrap so the gateway can select that KEK. It does not identify the ring entry; Ciphertext does.
	KeyID string
	// Plaintext is the 32-byte master key. Memory only — it is never written to disk.
	Plaintext []byte
	// Ciphertext is the wrapped master key. This is what the on-disk key ring stores.
	Ciphertext []byte
	// CreatedAt is the key service's time for this key, never zero. The ring stores it and the
	// heartbeat reports it, so a rekey is judged on the key service's clock.
	CreatedAt time.Time
}

// ErrIdentityMismatch wraps a KEK id that contradicts the identity a connector holds, whether a key ring
// or a generate's answer offered it.
var ErrIdentityMismatch = errors.New("KEK identity mismatch")

// instanceIdentity is a connector's TKFS identity, the id of the KEK that wraps this filesystem's data
// keys, set by AdoptIdentity once the key ring names it. Guarded because the heartbeat goroutine reads
// it while a ctlsock-driven rotation can be inside generate.
type instanceIdentity struct {
	mu sync.RWMutex
	id string
}

func (i *instanceIdentity) get() string {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.id
}

// adopt records the identity read from the key ring. A different id from the one held is an error
// rather than a silently kept first value.
func (i *instanceIdentity) adopt(id string) error {
	if id == "" {
		return nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.id == "" {
		i.id = id
		return nil
	}
	if i.id != id {
		return fmt.Errorf("%w: this filesystem's identity is KEK %q, but %q was offered", ErrIdentityMismatch, i.id, id)
	}
	return nil
}

// check confirms a generate answered under the KEK this filesystem uses. A mint has nothing to compare
// yet, and its caller adopts the minted id only after winning the ring's first entry.
func (i *instanceIdentity) check(id string) error {
	i.mu.RLock()
	defer i.mu.RUnlock()
	if i.id != "" && i.id != id {
		return fmt.Errorf("%w: this filesystem's identity is KEK %q, but %q was offered", ErrIdentityMismatch, i.id, id)
	}
	return nil
}

// DataKeyConnector is the client side of the KEK data-key API. Both the default gateway
// connector (mTLS to TrustedGateway) and the -search connector (mTLS to keep with a tenant token,
// or to Nexus) implement it; they differ only in endpoint, auth, and cert source. It is
// the sole key provider in the KEK model, replacing the envelope-model KMS connector.
type DataKeyConnector interface {
	// GenerateTKFSDataKey mints a fresh data key wrapped by the gateway KEK. Rotation is
	// performed by calling this again and appending the result to the key ring.
	GenerateTKFSDataKey() (TKFSDataKey, error)
	// UnwrapTKFSDataKey recovers the plaintext master key for a key-ring entry.
	UnwrapTKFSDataKey(keyID string, ciphertext []byte) (plaintext []byte, err error)
	// AdoptIdentity tells the connector this filesystem's identity, read back from its key ring.
	// A non-empty id that contradicts one already held is an error.
	AdoptIdentity(id string) error
	// Close releases the connector's network connections. Called from the unmount teardown.
	Close() error
}

// Heartbeater is the liveness-and-registration half of the key-service contract. Only the real
// connectors implement it; the mock has no route to beat to.
type Heartbeater interface {
	// Heartbeat reports this instance as alive and writing under key-ring index keyIdx, whose key the
	// key service created at keyCreatedAt, along with event. The key fields are what satisfy a rekey.
	Heartbeat(event model.TKFSHeartbeatEvent, keyIdx uint16, keyCreatedAt time.Time) (model.TKFSHeartbeatResponse, error)
}

// MaxConns is how many calls a connector has open to its key service at once.
const MaxConns = 4

// ErrDenied wraps every HTTP 403 from the gateway: the DN left the ACL, a blocklist entry names this
// instance, or the call failed instance binding. It is a decision rather than an outage, so the caller
// must not spend a retry budget on it.
var ErrDenied = errors.New("the gateway refused this instance")

// ErrSharedStorageRefused wraps the 409 a gateway requiring instance binding gives a -sharedstorage mount,
// since a filesystem bound to one machine cannot be shared between several. It wraps ErrDenied.
var ErrSharedStorageRefused = fmt.Errorf("%w: it requires instance binding, which a -sharedstorage mount cannot keep "+
	"(mount without -sharedstorage, or through a gateway that does not require binding)", ErrDenied)

// ErrNotImplemented wraps an HTTP 404 or 501: the route does not exist on the key service this
// mount is talking to. It is separated from every other failure because it says nothing about this
// instance — a build that predates a route still serves the ones it has — so it is neither a refusal
// nor an outage.
var ErrNotImplemented = errors.New("the key service does not implement this route")

// ErrUnauthenticated wraps an HTTP 401: the key service did not accept this instance's credentials,
// as when no Nexus user matches a search mount's cert.
var ErrUnauthenticated = errors.New("the key service did not accept this instance's credentials")

// certRejectionAlerts are the TLS alerts a server sends when it will not accept the client
// certificate. Go reports a peer's alert only as text ("remote error: tls: ..."), with no type to
// match on.
var certRejectionAlerts = []string{
	"remote error: tls: bad certificate",
	// Also matches "unknown certificate authority". certificate_unknown and unsupported_certificate are
	// what OpenSSL-, BoringSSL- and Java-based TLS terminators send for a rejected client certificate.
	"remote error: tls: unknown certificate",
	"remote error: tls: unsupported certificate",
	"remote error: tls: certificate required",
	"remote error: tls: revoked certificate",
	"remote error: tls: expired certificate",
	"remote error: tls: access denied",
}

// ErrCertRejected wraps a transport error that was a TLS alert refusing this instance's client
// certificate. Connectors tag it where the request failed (see transportErr), so text in a response
// body, such as a proxy repeating its own upstream TLS failure in a 5xx, is never mistaken for one.
var ErrCertRejected = errors.New("the key service refused this instance's client certificate")

// transportErr wraps a failed request's transport error, tagging it ErrCertRejected when it is a TLS
// alert refusing the client certificate.
func transportErr(err error) error {
	msg := err.Error()
	for _, alert := range certRejectionAlerts {
		if strings.Contains(msg, alert) {
			return fmt.Errorf("%w: %w", ErrCertRejected, err)
		}
	}
	return err
}

// CredentialsRejected reports whether err shows the key service rejecting this instance's
// credentials, as opposed to being unreachable: a 401, or a TLS alert refusing the client
// certificate, which is what removing the instance's CA from the gateway's trust set produces. A
// restart presents the same credentials and gets the same answer, so a mount that dies on one exits
// as revoked, not as an outage.
func CredentialsRejected(err error) bool {
	return errors.Is(err, ErrUnauthenticated) || errors.Is(err, ErrCertRejected)
}
