package main

import (
	"crypto/fips140"
	"fmt"

	"github.com/rfjakob/gocryptfs/v2/internal/tlog"
)

const tUsage = "" +
	"Usage: " + tlog.ProgramName + " -init|-info|-fsck [OPTIONS] CIPHERDIR\n" +
	"  or   " + tlog.ProgramName + " [OPTIONS] CIPHERDIR MOUNTPOINT\n"

// helpShort is what gets displayed when passed "-h" or on syntax error.
func helpShort() {
	printVersion()
	fmt.Print("\n")
	fmt.Print(tUsage)
	fmt.Printf(`
Common Options (use -hh to show all):
  -allow_other       Allow other users to access the mount
  -fg                Stay in the foreground
  -fusedebug         Debug FUSE calls
  -h, -help          This short help text
  -init              Initialize encrypted directory
  -gateway-host      Host:port of the TrustedGateway
  -gateway-cert-dir  Directory with the gateway mTLS material: tls.crt, tls.key, ca.crt
  -node-id           Unique identifier for the mount
  -mock-aws          Prove a mock AWS machine instead of reading EC2 IMDS
  -mock-kms          Use a mock gateway (bbolt-backed) for development and testing
  -search            Use TrustedSearch as a key provider
  -version           Print version information
  --                 Stop option parsing
`)
	printFIPSHelp()
}

// helpLong gets only displayed on "-hh"
func helpLong() {
	printVersion()
	fmt.Print("\n")
	fmt.Print(tUsage)
	fmt.Printf(`
Notes: All options can equivalently use "-" (single dash) or "--" (double dash).
       A standalone "--" stops option parsing.
`)
	fmt.Printf("\nOptions:\n")
	flagSet.PrintDefaults()
	printFIPSHelp()
}

// printFIPSHelp describes FIPS mode and says whether this binary runs in it.
func printFIPSHelp() {
	state := "does not run"
	if fips140.Enabled() {
		state = "runs"
	}
	fmt.Printf(`
FIPS mode (a GOFIPS140 build, or GODEBUG=fips140=on):
  File content uses only AES-GCM, and -xchacha is refused. File and xattr names
  are still encrypted with EME, which FIPS 140-3 does not approve, so FIPS mode
  approaches FIPS 140-3 compliance but does not reach it.
  This binary %s in FIPS mode.
`, state)
}
