//go:build compat

package compat

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/backendtest"
)

// TestLeastPrivilege is MIN-PERM (U9): the smallest permissions that the store
// guides name are enough. It repeats every conformance case, which together use
// each storage call that RumbuFS makes, and `rumbufs probe`, with the credential in
// RUMBUFS_COMPAT_<TARGET>_MIN_{ACCESS_KEY,SECRET_KEY}. Without one it is skipped.
func TestLeastPrivilege(t *testing.T) {
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			e := recEntry(t, target, "MIN-PERM", "")
			if os.Getenv("RUMBUFS_COMPAT_"+strings.ToUpper(target)+"_MIN_ACCESS_KEY") == "" {
				e.detail = "no smallest-permission credential was given"
				t.Skip(e.detail)
			}
			if env(t, target, "MIN_ACCESS_KEY") == env(t, target, "ACCESS_KEY") {
				t.Fatal("the smallest-permission credential is the usual one, which proves nothing")
			}
			for _, c := range backendtest.Cases() {
				t.Run(c.Name, func(t *testing.T) {
					backendtest.RunCaseIn(t, c, os.Getenv("RUMBUFS_COMPAT_RUN_PREFIX"), func(t *testing.T) backend.Backend { return newDriverAs(t, target, "MIN_") })
				})
			}
			t.Run("probe", func(t *testing.T) { probeAs(t, target, "MIN_") })
		})
	}
}

// probeAs runs `rumbufs probe` with one of the target's credentials. It prints
// the verdict lines only, which hold capability names and no value.
func probeAs(t *testing.T, target, id string) {
	t.Helper()
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	cfg := filepath.Join(t.TempDir(), "rumbufs.yaml")
	yaml := "dev: true\nstores:\n  " + target + ":\n    preset: " + target + "\n    endpoint: ${P_ENDPOINT}\n    region: ${P_REGION}\n    bucket: ${P_BUCKET}\n    path_style: true\n    access_key_id: ${P_ID}\n    secret_access_key: ${P_SECRET}\n" +
		"api_keys:\n  none:\n    hash: \"aaaaaaaaaaaa:sha256:" + strings.Repeat("0", 64) + "\"\n    scopes: [objects:read]\n    prefixes: \"*\"\n"
	if err := os.WriteFile(cfg, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(rumbufsBin, "probe", "--config", cfg, target) //nolint:gosec // the binary this run just built.
	cmd.Env = []string{
		"P_ENDPOINT=" + env(t, target, "ENDPOINT"), "P_REGION=" + env(t, target, "REGION"), "P_BUCKET=" + env(t, target, "BUCKET"),
		"P_ID=" + env(t, target, id+"ACCESS_KEY"), "P_SECRET=" + env(t, target, id+"SECRET_KEY"),
	}
	if out, err := cmd.Output(); err != nil {
		t.Errorf("rumbufs probe: %v\n%s", err, out)
	}
}

// TestRunPrefixGuard: a sweep deletes what is under the prefix, so nothing that
// could mean more than one run gets through.
func TestRunPrefixGuard(t *testing.T) {
	for p, want := range map[string]bool{
		"rp/2026-12-25-0a1b2c3d/": true,
		"":                        false, "/": false, "rp": false, "rp/": false, "rp//": false, "rp/x": false, "x/": false,
		"/rp/x/": false, " rp/x/": false, "rp/../": false, "rp/x/../../": false, "rp/x/y/": false,
	} {
		if validRunPrefix(p) != want {
			t.Errorf("validRunPrefix(%q) = %v", p, !want)
		}
	}
}
