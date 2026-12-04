package cli

import (
	"crypto/fips140"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/rfjakob/gocryptfs/v2/internal/configfile"
	"github.com/rfjakob/gocryptfs/v2/internal/contentenc"
	"github.com/rfjakob/gocryptfs/v2/internal/exitcodes"

	"github.com/rfjakob/gocryptfs/v2/tests/test_helpers"
)

// Create "-xchacha" fs
func TestInitXchacha(t *testing.T) {
	skipInFIPSMode(t)
	cDir := test_helpers.InitFS(nil, "-xchacha")
	// Check config file sanity
	c, err := configfile.Load(cDir + "/" + configfile.ConfDefaultName)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	if !c.IsFeatureFlagSet(configfile.FlagXChaCha20Poly1305) {
		t.Error("XChaCha20Poly1305 flag should be on")
	}
}

// Create and mount "-xchacha" fs, and see if we get the expected file sizes
// (xchacha has longer IVs).
func TestXchacha(t *testing.T) {
	skipInFIPSMode(t)
	cDir := test_helpers.InitFS(nil, "-xchacha", "-plaintextnames")
	pDir := cDir + ".mnt"
	test_helpers.MountOrExit(cDir, pDir, "-extpass", "echo test")
	defer test_helpers.UnmountPanic(pDir)

	if err := os.WriteFile(pDir+"/1byte", []byte("x"), 0700); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(cDir+"/1byte", &st); err != nil {
		t.Fatal(err)
	}
	// header (2 byte version + 16 byte file id) + 2 byte key-ring index + 192 bit xchacha iv
	// + 1 byte payload + 16 byte mac
	if st.Size != contentenc.HeaderLen+contentenc.KeyIdxLen+24+1+16 {
		t.Errorf("wrong size %d", st.Size)
	}

	// 1 MiB = 256 4kiB blocks
	if err := os.WriteFile(pDir+"/1MiB", make([]byte, 1024*1024), 0700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Stat(cDir+"/1MiB", &st); err != nil {
		t.Fatal(err)
	}
	// header (2 byte version + 16 byte file id)
	// + (2 byte key-ring index + 192 bit xchacha iv + 4096 byte payload + 16 byte mac)*256
	if st.Size != contentenc.HeaderLen+(contentenc.KeyIdxLen+24+4096+16)*256 {
		t.Errorf("wrong size %d", st.Size)
	}
}

// skipInFIPSMode skips a test that needs XChaCha20-Poly1305. These tests assume test.bash built
// the gocryptfs binary in the same FIPS mode as the test binary.
func skipInFIPSMode(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("XChaCha20-Poly1305 is not FIPS 140-3 approved")
	}
}

// In FIPS mode, "-init -xchacha" must exit with FIPSRefused and leave CIPHERDIR empty.
func TestInitXchachaRefusedInFIPSMode(t *testing.T) {
	if !fips140.Enabled() {
		t.Skip("needs FIPS mode: GOFIPS140=v1.26.0")
	}
	dir := t.TempDir()
	err := exec.Command(test_helpers.GocryptfsBinary, "-q", "-init", "-xchacha", "-mock-kms", dir).Run()
	if code := test_helpers.ExtractCmdExitCode(err); code != exitcodes.FIPSRefused {
		t.Errorf("exit code = %d, want FIPSRefused (%d)", code, exitcodes.FIPSRefused)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("-init left %d entries in CIPHERDIR", len(entries))
	}
}
