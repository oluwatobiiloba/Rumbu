package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const policyDoc = `dev: true
stores:
  docs:
    preset: r2
    bucket: docs
    region: auto
    access_key_id: AKIDEXAMPLEVALUE
    secret_access_key: SECRETEXAMPLEVALUE
    rules:
      - match: "public/**"
        visibility: public
      - match: "public/drafts/**"
        visibility: private
        max_visibility: private
      - match: "public/ids/**"
        classification: pii
      - match: "kyc/**"
        classification: sensitive
        signed_url_max_ttl: 5m
        max_bytes: 20MiB
      - match: "kyc/*/scans/**"
        classification: pii
        signed_url_max_ttl: 15m
        max_bytes: 5MiB
      - match: "a/*/c"
        visibility: public
      - match: "a/b/**"
        visibility: private
`

func runPolicy(t *testing.T, doc string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rumbufs.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut syncBuf
	a := append([]string{"policy", "explain", "--config", path}, args...)
	code = dispatch(context.Background(), a, []string{"RUMBUFS_DEV=true"}, &out, &errOut, serveHooks{})
	return code, out.String(), errOut.String()
}

func TestPolicyExplainCLI(t *testing.T) {
	golden, err := os.ReadFile("../../internal/access/testdata/explain/ex3-abc.golden")
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runPolicy(t, policyDoc, "docs", "a/b/c")
	if code != exitOK || out != string(golden) || errOut != "" {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr %q", code, out, errOut)
	}

	// --generated and the flag order do not matter.
	code, out, _ = runPolicy(t, policyDoc, "--generated", "docs", "kyc/u1/scans/a.png")
	if code != exitOK || !strings.Contains(out, "public          never        class sensitive\n") {
		t.Fatalf("exit %d, stdout %q", code, out)
	}

	// After -- a key may look like a flag.
	for _, args := range [][]string{{"--", "docs", "--generated"}, {"docs", "--", "--generated"}, {"--generated", "docs", "--", "-a"}} {
		if code, out, errOut := runPolicy(t, policyDoc, args...); code != exitOK || out == "" || errOut != "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}

	cases := []struct {
		name string
		args []string
		want int
		msg  string
	}{
		{"three names around --", []string{"docs", "a", "--", "b"}, exitUsage, "usage:"},
		{"unknown store", []string{"nope", "a/b"}, exitUsage, "unknown store"},
		{"invalid key", []string{"docs", "a/../SECRETKEY\x00"}, exitUsage, "invalid key"},
		{"reserved key", []string{"docs", ".rumbufs/x"}, exitUsage, "reserved key"},
		{"no arguments", nil, exitUsage, "usage:"},
		{"one argument", []string{"docs"}, exitUsage, "usage:"},
		{"three arguments", []string{"docs", "a", "b"}, exitUsage, "usage:"},
		{"unknown flag", []string{"--json", "docs", "a"}, exitUsage, "usage:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runPolicy(t, policyDoc, tc.args...)
			if code != tc.want || out != "" || !strings.Contains(errOut, tc.msg) {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
			}
			if strings.Contains(errOut, "SECRETKEY") {
				t.Fatalf("stderr echoes the key: %q", errOut)
			}
			if tc.msg != "usage:" && !strings.HasPrefix(errOut, "rumbufs: ") {
				t.Fatalf("stderr %q lacks the rumbufs: prefix", errOut)
			}
		})
	}
}

func TestPolicyExplainRefusedConfig(t *testing.T) {
	code, out, errOut := runPolicy(t, "dev: true\nstores: nonsense\n", "docs", "a")
	if code != exitFailure || out != "" || !strings.HasPrefix(errOut, "rumbufs: ") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestPolicyUsage(t *testing.T) {
	var out, errOut syncBuf
	if code := dispatch(context.Background(), []string{"policy"}, nil, &out, &errOut, serveHooks{}); code != exitUsage {
		t.Fatalf("exit %d", code)
	}
	if code := dispatch(context.Background(), []string{"policy", "explain", "--help"}, nil, &out, &errOut, serveHooks{}); code != exitOK || !strings.Contains(out.String(), "policy explain") {
		t.Fatalf("exit %d, stdout %q", code, out.String())
	}
}

// TestPolicyExplainOtherName: no rule can say what holds for a name that the
// store reads as another one.
func TestPolicyExplainOtherName(t *testing.T) {
	for preset, ok := range map[string]bool{"r2": true, "garage": true, "seaweedfs": false} {
		code, out, errOut := runPolicy(t, strings.Replace(policyDoc, "preset: r2", "preset: "+preset, 1), "docs", "kyc//SECRETKEY")
		if ok != (code == exitOK && out != "") || !ok && (code != exitUsage || !strings.Contains(errOut, "no such key")) || strings.Contains(errOut, "SECRETKEY") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", preset, code, out, errOut)
		}
	}
}
