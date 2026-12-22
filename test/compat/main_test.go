//go:build compat

package compat

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// rumbuBin is the binary built by TestMain for the HTTP cases.
var (
	rumbuBin string
	buildErr error
)

func TestMain(m *testing.M) { os.Exit(runMain(m)) }

func runMain(m *testing.M) int {
	if os.Getenv("RUMBU_COMPAT_SWEEP") == "1" { // the sweep records no case and writes no report
		return m.Run()
	}
	if v := os.Getenv("RUMBU_COMPAT_CHECKSUMS"); v != "" && v != "when_required" && v != "when_supported" {
		fmt.Fprintln(os.Stderr, "compat: RUMBU_COMPAT_CHECKSUMS must be when_required or when_supported")
		return 1
	}
	var targets []string
	for _, name := range strings.Split(os.Getenv("RUMBU_COMPAT_TARGETS"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			targets = append(targets, name)
		}
	}
	if len(targets) == 0 { // the tests fail on their own, naming the variable
		return m.Run()
	}
	for _, name := range targets {
		if name != "garage" && name != "seaweedfs" && !validRunPrefix(os.Getenv("RUMBU_COMPAT_RUN_PREFIX")) {
			fmt.Fprintf(os.Stderr, "compat: %s is not a throwaway store: RUMBU_COMPAT_RUN_PREFIX must be rp/<run>/\n", name)
			return 1
		}
	}
	dir, err := os.MkdirTemp("", "rumbu-compat-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "compat: cannot create a temp directory")
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	rumbuBin = filepath.Join(dir, "rumbu")
	if out, err := exec.Command("go", "build", "-o", rumbuBin, "../../cmd/rumbu").CombinedOutput(); err != nil { //nolint:gosec // a fixed command; rumbuBin is a temp path.
		buildErr = fmt.Errorf("go build ../../cmd/rumbu: %w\n%s", err, out)
	}

	code := m.Run()
	stopServer()
	if err := writeReports("out", targets); err != nil {
		fmt.Fprintln(os.Stderr, "compat: cannot write the reports:", err)
		code = 1
	}
	return code
}
