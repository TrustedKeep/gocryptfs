package main

import (
	"fmt"
	"os"

	"github.com/google/uuid"
	"github.com/rfjakob/gocryptfs/v2/internal/configfile"
	"github.com/rfjakob/gocryptfs/v2/internal/exitcodes"
	"github.com/rfjakob/gocryptfs/v2/internal/tlog"
)

// isEmptyDir checks if "dir" exists and is an empty directory.
// Returns an *os.PathError if Stat() on the path fails.
func isEmptyDir(dir string) error {
	err := isDir(dir)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	return fmt.Errorf("directory %s not empty", dir)
}

// isDir checks if "dir" exists and is a directory.
func isDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return nil
}

// initDir handles "gocryptfs -init". It prepares a directory for use as a gocryptfs storage
// directory: the cipherdir must be empty, and it creates gocryptfs.conf. It does not contact the
// key service and writes no key ring: the first mount generates the data key, creates the
// key ring and — because the root gocryptfs.diriv has to name the key its filenames use —
// writes that too (mount.go).
func initDir(args *argContainer) {
	err := isEmptyDir(args.cipherdir)
	if err != nil {
		tlog.Fatal.Printf("Invalid cipherdir: %v", err)
		os.Exit(exitcodes.CipherDir)
	}

	// Resolve the NodeID once and persist it: every mount reads it back from the config.
	nodeID := args.nodeID
	if nodeID == "" {
		nodeID = uuid.NewString()
	}

	err = configfile.Create(&configfile.CreateArgs{
		Filename:           args.config,
		PlaintextNames:     args.plaintextnames,
		DeterministicNames: args.deterministic_names,
		XChaCha20Poly1305:  args.xchacha,
		NodeID:             nodeID,
		MockAWS:            args.mockAWS,
		MockKMS:            args.mockKMS,
		IsSearch:           args.isSearch,
		GatewayHost:        args.gatewayHost,
		LongNameMax:        args.longnamemax,
	})
	if err != nil {
		tlog.Fatal.Println(err)
		os.Exit(exitcodes.WriteConf)
	}
	tlog.Info.Println(tlog.ColorGreen + "The TKFS filesystem has been created successfully." + tlog.ColorReset)
}
