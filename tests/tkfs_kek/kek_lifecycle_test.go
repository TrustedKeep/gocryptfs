// Package tkfs_kek holds end-to-end integration tests for the TKFS KEK data-key lifecycle and key
// rotation, driven through the real gocryptfs binary and real FUSE mounts. They use the in-process
// mock gateway (-mock-kms) so no live key service is required.
package tkfs_kek

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/rfjakob/gocryptfs/v2/internal/configfile"
	"github.com/rfjakob/gocryptfs/v2/internal/exitcodes"
	"github.com/rfjakob/gocryptfs/v2/internal/nametransform"
	"github.com/rfjakob/gocryptfs/v2/tests/test_helpers"
)

// TestKEKFullLifecycle exercises the whole KEK data-key lifecycle: -init writes the config and no
// key ring at all; the first mount mints a gateway-wrapped data key, persists only its ciphertext,
// and HKDF-derives the filename + content crypto. A file written through the mount must still be
// readable after an unmount + remount — which can only work if the master key is recovered by
// unwrapping the persisted ciphertext through the gateway, since nothing plaintext is kept on disk
// or across the mount.
func TestKEKFullLifecycle(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	os.Chmod(cDir, 0777)
	pDir := cDir + ".mnt"

	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	fn := filepath.Join(pDir, "greeting.txt")
	want := []byte("hello KEK world")
	if err := os.WriteFile(fn, want, 0600); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatalf("write through mount: %v", err)
	}
	test_helpers.UnmountPanic(pDir)

	// Remount forces the key to be re-derived by unwrapping the key-ring ciphertext again.
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	defer test_helpers.UnmountPanic(pDir)

	got, err := os.ReadFile(fn)
	if err != nil {
		t.Fatalf("read after remount: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("content mismatch after remount: got %q, want %q", got, want)
	}
}

// TestKEKLifecycleViaHarnessDefault proves the test harness's default -mock-kms injection: a plain
// InitFS with no key-source flag must init and mount under the KEK model with no live key service,
// because InitFS now appends -mock-kms and the mock persists the KEK keyed by NodeID so the later
// mount recovers it.
func TestKEKLifecycleViaHarnessDefault(t *testing.T) {
	cDir := test_helpers.InitFS(t) // no -mock-kms passed: relies on the harness injecting it
	os.Chmod(cDir, 0777)
	pDir := cDir + ".mnt"
	test_helpers.MountOrFatal(t, cDir, pDir, "-extpass=echo test")
	defer test_helpers.UnmountPanic(pDir)

	fn := filepath.Join(pDir, "hello.txt")
	want := []byte("harness-injected mock works")
	if err := os.WriteFile(fn, want, 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := os.ReadFile(fn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("content mismatch: got %q, want %q", got, want)
	}
}

// parsedConf is the subset of gocryptfs.conf these tests assert on. Note what is NOT here: the
// config carries no key material at all, since the key ring lives in its own file.
type parsedConf struct {
	Version      uint16
	FeatureFlags []string
	NodeID       string
}

func readConf(t *testing.T, cDir string) parsedConf {
	t.Helper()
	confBytes, err := os.ReadFile(filepath.Join(cDir, "gocryptfs.conf"))
	if err != nil {
		t.Fatal(err)
	}
	var cf parsedConf
	if err := json.Unmarshal(confBytes, &cf); err != nil {
		t.Fatalf("parse config: %v", err)
	}
	// The config must never grow a key field: assert on the raw bytes, not just the struct,
	// since an unknown field would be silently dropped by Unmarshal.
	for _, forbidden := range []string{"KeyRing", "Ciphertext", "Plaintext", "MasterKey", "EncryptedKey"} {
		if bytes.Contains(confBytes, []byte(forbidden)) {
			t.Errorf("gocryptfs.conf contains %q; key material belongs in the key-ring file", forbidden)
		}
	}
	return cf
}

// readKeyRing parses the ring's entry files, indexed by ring index. absent reports that there is no
// entry at all, which is the state -init leaves behind.
func readKeyRing(t *testing.T, cDir string) (kr parsedKeyRing, absent bool) {
	t.Helper()
	dir := configfile.KeyRingDir(cDir)
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return kr, true
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		idx, err := strconv.Atoi(e.Name())
		if err != nil || len(e.Name()) != 5 {
			continue
		}
		js, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"Plaintext", "MasterKey", "OpCount"} {
			if bytes.Contains(js, []byte(forbidden)) {
				t.Errorf("key-ring entry %s contains %q", e.Name(), forbidden)
			}
		}
		for len(kr.Keys) <= idx {
			kr.Keys = append(kr.Keys, ringEntry{})
		}
		if err := json.Unmarshal(js, &kr.Keys[idx]); err != nil {
			t.Fatalf("parse key-ring entry %s: %v", e.Name(), err)
		}
	}
	return kr, len(kr.Keys) == 0
}

// parsedKeyRing is the subset of the key ring these tests assert on.
type parsedKeyRing struct {
	Keys []ringEntry
}

type ringEntry struct {
	KeyID      string
	Ciphertext []byte
}

// TestKEKFirstMountPersistsOnlyCiphertext asserts the on-disk invariants of the KEK model.
// -init writes a format-v3 config and NO key-ring file — it never contacts the key service. The
// first mount generates the data key and writes exactly one key-ring entry holding only a key id
// and a KEK ciphertext, never a plaintext master key. Neither file has a plaintext-key field at
// all, so the recovered key exists only in memory while mounted.
func TestKEKFirstMountPersistsOnlyCiphertext(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")

	cf := readConf(t, cDir)
	if cf.Version != 3 {
		t.Errorf("config version = %d, want 3 (the KEK hard format break)", cf.Version)
	}
	if cf.NodeID == "" {
		t.Error("config is missing NodeID")
	}
	if _, err := os.Stat(configfile.KeyRingDir(cDir)); !os.IsNotExist(err) {
		t.Fatalf("key ring exists after -init (%v), want none (the first mount generates the key)", err)
	}
	// -init must not even CONTACT the key service: with -mock-kms the first connector use
	// creates the per-NodeID bbolt store (mockGatewayDBPath), so its absence proves no call
	// was made. NodeID is a UUID, which the path sanitizer passes through unchanged.
	mockDB := filepath.Join(os.TempDir(), "tkfs_mock_gateway_"+cf.NodeID+".db")
	if _, err := os.Stat(mockDB); !os.IsNotExist(err) {
		t.Errorf("mock gateway store %q exists right after -init: init contacted the key service", mockDB)
	}

	// First mount: generates the data key and persists its ciphertext as ring entry 0.
	os.Chmod(cDir, 0777)
	pDir := cDir + ".mnt"
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	// Read the ring while still mounted: the entry must be persisted BEFORE the mount serves
	// I/O (crash safety), not at unmount time.
	kr, absent := readKeyRing(t, cDir)
	test_helpers.UnmountPanic(pDir)
	if absent {
		t.Fatal("no key-ring entry after the first mount")
	}
	if len(kr.Keys) != 1 {
		t.Fatalf("key ring has %d entries after the first mount, want exactly 1", len(kr.Keys))
	}
	entry := kr.Keys[0]
	if entry.KeyID == "" {
		t.Error("key-ring entry is missing KeyID")
	}
	if len(entry.Ciphertext) == 0 {
		t.Error("key-ring entry is missing Ciphertext")
	}
	// The config must be untouched by the first mount: it is static, and only the ring grows.
	readConf(t, cDir)
	if _, err := os.Stat(mockDB); err != nil {
		t.Errorf("mock gateway store %q missing after the first mount: %v", mockDB, err)
	}

	// A later mount takes the unwrap path and must leave the ring untouched — same single
	// entry, same KeyID, no second generate.
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	test_helpers.UnmountPanic(pDir)
	kr, _ = readKeyRing(t, cDir)
	if len(kr.Keys) != 1 || kr.Keys[0].KeyID != entry.KeyID {
		t.Errorf("key ring changed on remount: %+v, want the single entry %q", kr.Keys, entry.KeyID)
	}
}

// TestKeyRingHiddenFromMount: the key ring sits in the cipherdir root next to gocryptfs.conf, so
// like the config it must not show up inside the mount — a readdir of the plaintext root would
// otherwise expose it as an undecryptable name, and tools walking the mount would trip on it.
func TestKeyRingHiddenFromMount(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	os.Chmod(cDir, 0777)
	pDir := cDir + ".mnt"
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	defer test_helpers.UnmountPanic(pDir)

	// The first mount has created it by now.
	if _, err := os.Stat(configfile.KeyRingDir(cDir)); err != nil {
		t.Fatalf("key ring missing in cipherdir: %v", err)
	}
	entries, err := os.ReadDir(pDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("a fresh mount lists %v, want nothing", entries)
	}
}

// A first mount whose key ring cannot be written fails instead of serving. A read-only KR/ stops it at
// creating KR/nodes, before it mints a key; entry 0's own persist failing has no test here.
func TestKEKFirstMountFailsClosedWhenPersistFails(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	pDir := cDir + ".mnt"

	ringDir := configfile.KeyRingDir(cDir)
	if err := os.MkdirAll(filepath.Join(ringDir, "ops"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ringDir, 0500); err != nil {
		t.Fatal(err)
	}
	err := test_helpers.Mount(cDir, pDir, false, "-mock-kms", "-extpass=echo test")
	if err == nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal("first mount must fail when the key ring cannot be written")
	}
	if code := test_helpers.ExtractCmdExitCode(err); code != exitcodes.WriteConf {
		t.Errorf("exit code %d (%v), want %d", code, err, exitcodes.WriteConf)
	}
	if _, absent := readKeyRing(t, cDir); !absent {
		t.Error("a key-ring entry exists after its write failed")
	}
	if err := os.Chmod(ringDir, 0700); err != nil {
		t.Fatal(err)
	}
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	defer test_helpers.UnmountPanic(pDir)
	if err := os.WriteFile(filepath.Join(pDir, "f"), []byte("x"), 0600); err != nil {
		t.Errorf("write after the retry: %v", err)
	}
}

// A root diriv left by a first mount that crashed before publishing entry 0 is kept if valid and
// replaced if not; either way the next first mount serves, and its names survive a remount.
func TestKEKFirstMountAfterLeftoverRootDirIV(t *testing.T) {
	for _, c := range []struct {
		name    string
		content []byte
		kept    bool
	}{
		{"valid", nametransform.DirIVRecord(0, false), true},
		{"truncated", []byte("short"), false},
		{"wrong index", nametransform.DirIVRecord(1, false), false},
	} {
		cDir := test_helpers.InitFS(t, "-mock-kms")
		pDir := cDir + ".mnt"
		dirIV := filepath.Join(cDir, nametransform.DirIVFilename)
		if err := os.WriteFile(dirIV, c.content, 0400); err != nil {
			t.Fatal(err)
		}
		// Replacing a malformed one is logged at Info only, so -wpanic stays on.
		test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
		if err := os.WriteFile(filepath.Join(pDir, "f"), []byte("x"), 0600); err != nil {
			t.Errorf("%s: write: %v", c.name, err)
		}
		test_helpers.UnmountPanic(pDir)
		got, err := os.ReadFile(dirIV)
		if err != nil {
			t.Fatal(err)
		}
		if _, idx, err := nametransform.CheckDirIVRecord(got, false); err != nil || idx != 0 {
			t.Errorf("%s: root diriv after the first mount: index %d, %v", c.name, idx, err)
		}
		if kept := bytes.Equal(got, c.content); kept != c.kept {
			t.Errorf("%s: leftover kept = %v, want %v", c.name, kept, c.kept)
		}
		test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
		if got, err := os.ReadFile(filepath.Join(pDir, "f")); err != nil || string(got) != "x" {
			t.Errorf("%s: read after remount = %q, %v", c.name, got, err)
		}
		test_helpers.UnmountPanic(pDir)
	}
}

// TestKEKFirstMountRefusesReadOnly: the first mount must persist the generated key into the
// cipherdir, which "-ro" both forbids in spirit and (on read-only storage) in practice — so
// it fails closed with a clear message instead of silently writing.
func TestKEKFirstMountRefusesReadOnly(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	pDir := cDir + ".mnt"

	if err := test_helpers.Mount(cDir, pDir, false, "-ro", "-mock-kms", "-extpass=echo test"); err == nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal("read-only first mount must be refused (no data key persisted yet)")
	}
	// A writable first mount, then -ro, is the supported order.
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	test_helpers.UnmountPanic(pDir)
	test_helpers.MountOrFatal(t, cDir, pDir, "-ro", "-mock-kms", "-extpass=echo test")
	test_helpers.UnmountPanic(pDir)
}

// TestKEKRefusesGenerateOverExistingData: a missing key ring is only valid while the cipherdir
// looks exactly as -init left it. If the ring was deleted, or the cipherdir was restored from a
// pre-first-mount backup while already holding files, generating a fresh key would orphan those
// files — the mount must fail closed instead.
func TestKEKRefusesGenerateOverExistingData(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	pDir := cDir + ".mnt"

	stray := filepath.Join(cDir, "leftover-ciphertext.bin")
	if err := os.WriteFile(stray, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := test_helpers.Mount(cDir, pDir, false, "-mock-kms", "-extpass=echo test"); err == nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal("first mount must refuse to generate a key over a cipherdir with existing data")
	}
	if err := os.Remove(stray); err != nil {
		t.Fatal(err)
	}
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	test_helpers.UnmountPanic(pDir)
}

// A second mount of a mounted filesystem is refused.
func TestSecondMountIsRefused(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	pDir := cDir + ".mnt"
	pDir2 := cDir + ".mnt2"
	if err := os.Mkdir(pDir2, 0700); err != nil {
		t.Fatal(err)
	}
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	defer test_helpers.UnmountPanic(pDir)

	err := test_helpers.Mount(cDir, pDir2, false, "-mock-kms", "-extpass=echo test")
	if err == nil {
		test_helpers.UnmountPanic(pDir2)
		t.Fatal("second mount of a mounted filesystem must be refused")
	}
	if code := test_helpers.ExtractCmdExitCode(err); code != exitcodes.AlreadyMounted {
		t.Errorf("exit code = %d, want %d", code, exitcodes.AlreadyMounted)
	}
}
