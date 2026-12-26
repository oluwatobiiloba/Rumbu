//go:build compat

package compat

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// rumbufsBin is the binary built by TestMain for the HTTP cases.
var (
	rumbufsBin string
	buildErr   error
)

func TestMain(m *testing.M) { os.Exit(runMain(m)) }

// filtered reports whether -run or -skip left out tests.
func filtered() bool {
	for _, name := range []string{"test.run", "test.skip"} {
		if f := flag.Lookup(name); f != nil && f.Value.String() != "" {
			return true
		}
	}
	return false
}

func runMain(m *testing.M) int {
	if os.Getenv("RUMBUFS_COMPAT_SWEEP") == "1" { // the sweep records no case and writes no report
		return m.Run()
	}
	if v := os.Getenv("RUMBUFS_COMPAT_CHECKSUMS"); v != "" && v != "when_required" && v != "when_supported" {
		fmt.Fprintln(os.Stderr, "compat: RUMBUFS_COMPAT_CHECKSUMS must be when_required or when_supported")
		return 1
	}
	var targets []string
	for _, name := range strings.Split(os.Getenv("RUMBUFS_COMPAT_TARGETS"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			targets = append(targets, name)
		}
	}
	if len(targets) == 0 { // the tests fail on their own, naming the variable
		return m.Run()
	}
	for _, name := range targets {
		if name != "garage" && name != "seaweedfs" && !validRunPrefix(os.Getenv("RUMBUFS_COMPAT_RUN_PREFIX")) {
			fmt.Fprintf(os.Stderr, "compat: %s is not a throwaway store: RUMBUFS_COMPAT_RUN_PREFIX must be rp/<run>/\n", name)
			return 1
		}
	}
	dir, err := os.MkdirTemp("", "rumbufs-compat-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "compat: cannot create a temp directory")
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	rumbufsBin = filepath.Join(dir, "rumbufs")
	if out, err := exec.Command("go", "build", "-o", rumbufsBin, "../../cmd/rumbufs").CombinedOutput(); err != nil { //nolint:gosec // a fixed command; rumbufsBin is a temp path.
		buildErr = fmt.Errorf("go build ../../cmd/rumbufs: %w\n%s", err, out)
	}

	code := m.Run()
	stopServer()
	out := "out"
	if filtered() && reportLabel("") == "" {
		// The full report stays. The checksum run is filtered on purpose, and has
		// a report name of its own.
		out = filepath.Join(out, "partial")
		fmt.Fprintln(os.Stderr, "compat: not every test ran, so the reports go to test/compat/"+filepath.ToSlash(out))
	}
	if err := writeReports(out, targets); err != nil {
		fmt.Fprintln(os.Stderr, "compat: cannot write the reports:", err)
		code = 1
	}
	return code
}
