package tkc

import (
	"os"
	"sync"

	"github.com/rfjakob/gocryptfs/v2/internal/exitcodes"
	"github.com/rfjakob/gocryptfs/v2/internal/tlog"
)

var (
	dkc      DataKeyConnector
	initOnce sync.Once
)

// ConnectOptions configures Connect. MockAWS concerns binding, which is the gateway's, so the search
// connector does not take it.
type ConnectOptions struct {
	GatewayHost    string
	GatewayCertDir string
	// NodeID identifies this mount on every call.
	NodeID string
	// MockStoreID names the mock's key store: the config's NodeID, so mock mounts share a store only when
	// they share a config NodeID.
	MockStoreID   string
	MockKMS       bool
	MockAWS       bool
	Search        bool
	SharedStorage bool
}

// Connect establishes the KEK data-key connector, once: with -search, keep, or Nexus when the ramdisk's
// gw.provider says so; an in-process mock with -mock-kms; and TrustedGateway otherwise. The instance
// identity lives in the key ring, which is not loaded yet, so the caller hands it over with
// DataKey().AdoptIdentity.
func Connect(o ConnectOptions) {
	initOnce.Do(func() {
		switch {
		case o.Search:
			tlog.Info.Printf("Opening TrustedSearch key provider")
			dkc = newSearchConnector(o.NodeID, o.SharedStorage)
		case o.MockKMS:
			tlog.Info.Printf("Opening mock gateway local store")
			dkc = newMockGatewayConnector(o.MockStoreID, "")
		default:
			tlog.Info.Printf("Connecting to TrustedGateway: %s", o.GatewayHost)
			dkc = newGatewayConnector(o.GatewayHost, o.GatewayCertDir, o.NodeID, o.MockAWS, o.SharedStorage)
		}
	})
}

// DataKey retrieves the KEK data-key connector established by Connect.
func DataKey() DataKeyConnector {
	if dkc == nil {
		tlog.Fatal.Printf("Attempted to retrieve data-key connector before initialization")
		os.Exit(exitcodes.Other)
	}
	return dkc
}
