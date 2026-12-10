package configfile

import (
	"crypto/fips140"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rfjakob/gocryptfs/v2/internal/contentenc"
	"github.com/rfjakob/gocryptfs/v2/internal/cryptocore"
	"github.com/rfjakob/gocryptfs/v2/internal/exitcodes"
)

// TestLoadOldFormatRejected verifies the v3 format break: an old format-2 config (pre-KEK) is
// rejected fail-closed rather than silently mounted.
func TestLoadOldFormatRejected(t *testing.T) {
	_, err := Load("config_test/PlaintextNames.conf")
	if err == nil {
		t.Error("expected old format-2 config to be rejected, but Load succeeded")
	} else if testing.Verbose() {
		fmt.Println(err)
	}
}

// TestLoadV2StrangeFeature checks that Load refuses an unknown feature flag. Upstream's
// config_test/StrangeFeature.conf is format 2, which the version check rejects before the flags are
// read, so the test writes a current-format config that differs from a valid one only by the
// unknown flag.
func TestLoadV2StrangeFeature(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "gocryptfs.conf")
	if err := Create(testCreateArgs(conf)); err != nil {
		t.Fatal(err)
	}
	cf, err := Load(conf)
	if err != nil {
		t.Fatalf("baseline config should load: %v", err)
	}
	const flag = "StrangeFeatureFlag"
	cf.FeatureFlags = append(cf.FeatureFlags, flag)
	// Not cf.WriteFile: it validates, and so refuses to write the flag. Create left the file 0400,
	// so remove it before writing it again.
	js, err := json.Marshal(cf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(conf); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, js, 0400); err != nil {
		t.Fatal(err)
	}

	_, err = Load(conf)
	if err == nil {
		t.Fatal("Loading unknown feature must fail but it didn't")
	}
	if !strings.Contains(err.Error(), flag) {
		t.Errorf("error should name the unknown flag %q: %v", flag, err)
	}
	if e, ok := err.(exitcodes.Err); !ok || e.Code() != exitcodes.LoadConf {
		t.Errorf("error should carry exit code LoadConf (%d): %#v", exitcodes.LoadConf, err)
	}
}

// testCreateArgs returns CreateArgs with the required NodeID. Create writes no key ring — the
// first mount generates the data key.
func testCreateArgs(filename string) *CreateArgs {
	return &CreateArgs{
		Filename: filename,
		NodeID:   "test-node",
	}
}

func TestCreateConfDefault(t *testing.T) {
	err := Create(testCreateArgs("config_test/tmp.conf"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load("config_test/tmp.conf")
	if err != nil {
		t.Fatal(err)
	}
	// Check that all expected feature flags are set
	want := []flagIota{
		FlagDirIV, FlagEMENames, FlagLongNames,
		FlagRaw64,
	}
	for _, f := range want {
		if !c.IsFeatureFlagSet(f) {
			t.Errorf("Feature flag %q should be set but is not", knownFlags[f])
		}
	}
}

func TestCreateConfPlaintextnames(t *testing.T) {
	args := testCreateArgs("config_test/tmp.conf")
	args.PlaintextNames = true
	if err := Create(args); err != nil {
		t.Fatal(err)
	}
	c, err := Load("config_test/tmp.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsFeatureFlagSet(FlagPlaintextNames) {
		t.Errorf("FeatureFlags = %v, want PlaintextNames", c.FeatureFlags)
	}
}

func TestCreateConfLongNameMax(t *testing.T) {
	args := testCreateArgs("config_test/tmp.conf")
	args.LongNameMax = 100
	if err := Create(args); err != nil {
		t.Fatal(err)
	}
	c, err := Load("config_test/tmp.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsFeatureFlagSet(FlagLongNameMax) {
		t.Error("FlagLongNameMax should be set but is not")
	}
	if c.LongNameMax != args.LongNameMax {
		t.Errorf("wrong LongNameMax value: want=%d have=%d", args.LongNameMax, c.LongNameMax)
	}
}

func TestIsFeatureFlagKnown(t *testing.T) {
	// Test a few hardcoded values
	testKnownFlags := []string{"DirIV", "PlaintextNames", "EMENames", "LongNames"}
	// And also everything in knownFlags (yes, it is likely that we end up with
	// some duplicates. Does not matter.)
	for _, f := range knownFlags {
		testKnownFlags = append(testKnownFlags, f)
	}

	for _, f := range testKnownFlags {
		if !isFeatureFlagKnown(f) {
			t.Errorf("flag %q should be known", f)
		}
	}

	// GCMIV128 (128-bit GCM IVs) and AESSIV name content ciphers this fork does not have.
	for _, f := range []string{"StrangeFeatureFlag", "GCMIV128", "AESSIV"} {
		if isFeatureFlagKnown(f) {
			t.Errorf("flag %q should be NOT known", f)
		}
	}
}

// A validation failure must carry the exit code that matches WHY it failed. An old on-disk format
// is DeprecatedFS ("migrate this filesystem"); a self-contradictory config is LoadConf. Reporting
// the second as the first told operators to migrate a filesystem that was merely corrupt.
func TestValidateExitCodes(t *testing.T) {
	good := func() *ConfFile {
		return &ConfFile{
			Version: contentenc.CurrentVersion,
			NodeID:  "node-1",
		}
	}
	if err := good().Validate(); err != nil {
		t.Fatalf("baseline config should validate: %v", err)
	}

	codeOf := func(t *testing.T, err error) int {
		t.Helper()
		if err == nil {
			t.Fatal("expected an error")
		}
		e, ok := err.(exitcodes.Err)
		if !ok {
			t.Fatalf("error does not carry an exit code: %v", err)
		}
		return e.Code()
	}

	old := good()
	old.Version = contentenc.CurrentVersion - 1
	if got := codeOf(t, old.Validate()); got != exitcodes.DeprecatedFS {
		t.Errorf("old format: exit code = %d, want DeprecatedFS (%d)", got, exitcodes.DeprecatedFS)
	}

	// A content cipher this fork does not have is an unknown flag: malformed, not deprecated.
	for _, f := range []string{"GCMIV128", "AESSIV"} {
		bad := good()
		bad.FeatureFlags = append(bad.FeatureFlags, f)
		if got := codeOf(t, bad.Validate()); got != exitcodes.LoadConf {
			t.Errorf("%s: exit code = %d, want LoadConf (%d)", f, got, exitcodes.LoadConf)
		}
	}

	unknown := good()
	unknown.FeatureFlags = append(unknown.FeatureFlags, "NoSuchFlag")
	if got := codeOf(t, unknown.Validate()); got != exitcodes.LoadConf {
		t.Errorf("unknown flag: exit code = %d, want LoadConf (%d)", got, exitcodes.LoadConf)
	}
}

// A filesystem gets no identity at -init: its KekID is the KEK id the first mount records in the
// key ring, so a freshly created config has none and must still validate.
func TestCreateAssignsNoIdentity(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "gocryptfs.conf")
	if err := Create(testCreateArgs(conf)); err != nil {
		t.Fatal(err)
	}
	cf, err := Load(conf)
	if err != nil {
		t.Fatal(err)
	}
	if err := cf.Validate(); err != nil {
		t.Errorf("a config that has never mounted must validate: %v", err)
	}
	if cf.NodeID != "test-node" {
		t.Errorf("NodeID = %q, want the one that was passed in", cf.NodeID)
	}
	// No ring, so no identity — "no keys yet" and "no identity yet" are the same fact.
	kr, err := LoadKeyRing(filepath.Dir(conf))
	if err != nil {
		t.Fatal(err)
	}
	if id := kr.KekID(); id != "" {
		t.Errorf("identity = %q, want empty before the first generate", id)
	}
}

// A config with no NodeID is refused at load: a blocklist entry naming a node cannot match a field
// that is never sent.
func TestValidateRequiresNodeID(t *testing.T) {
	good := ConfFile{
		Version: contentenc.CurrentVersion,
		NodeID:  "node-1",
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("baseline config should validate: %v", err)
	}
	noNode := good
	noNode.NodeID = ""
	if err := noNode.Validate(); err == nil {
		t.Error("a config with no NodeID must be rejected")
	}
}

// A mount takes its content cipher from the config, so ContentEncryption is where FIPS mode
// refuses a filesystem created with -xchacha. Outside FIPS mode it must still select XChaCha.
func TestContentEncryptionFIPS(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "gocryptfs.conf")
	args := testCreateArgs(conf)
	args.XChaCha20Poly1305 = true
	if err := Create(args); err != nil {
		t.Fatal(err)
	}
	cf, err := Load(conf)
	if err != nil {
		t.Fatal(err)
	}
	algo, err := cf.ContentEncryption()
	if !fips140.Enabled() {
		if err != nil || algo != cryptocore.BackendXChaCha20Poly1305 {
			t.Errorf("ContentEncryption = %v, %v; want XChaCha20-Poly1305", algo, err)
		}
		return
	}
	if err == nil {
		t.Fatalf("FIPS mode selected %v for an XChaCha20-Poly1305 filesystem", algo)
	}
	if e, ok := err.(exitcodes.Err); !ok || e.Code() != exitcodes.FIPSRefused {
		t.Errorf("error should carry exit code FIPSRefused (%d): %#v", exitcodes.FIPSRefused, err)
	}

	// The default filesystem uses AES-GCM, which FIPS mode accepts.
	gcm := filepath.Join(t.TempDir(), "gocryptfs.conf")
	if err := Create(testCreateArgs(gcm)); err != nil {
		t.Fatal(err)
	}
	if cf, err = Load(gcm); err != nil {
		t.Fatal(err)
	}
	if algo, err = cf.ContentEncryption(); err != nil || algo != cryptocore.BackendGoGCM {
		t.Errorf("ContentEncryption = %v, %v; want AES-GCM", algo, err)
	}
}
