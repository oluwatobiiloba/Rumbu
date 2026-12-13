package access

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
)

var update = flag.Bool("update", false, "rewrite the explain golden files")

func example1() []Rule {
	return []Rule{{Match: "public/**", Visibility: vp(backend.Public)}}
}

func example2() []Rule {
	return []Rule{
		{Match: "public/**", Visibility: vp(backend.Public)},
		{Match: "avatars/**", Class: backend.ClassPII, PublicCacheTTL: dp(10 * time.Minute)},
		{Match: "kyc/**", Class: backend.ClassSensitive, SignedURLMaxTTL: 5 * time.Minute},
	}
}

// TestExplainGolden pins the text of ADR 0010's worked examples. -update
// rewrites the files.
func TestExplainGolden(t *testing.T) {
	const uuid = "avatars/0190f3a2-7c1b-7d2e-9a4f-3b5c6d7e8f90"
	cases := []struct {
		file      string
		def       DefaultClass
		rules     []Rule
		key       string
		generated bool
	}{
		{"ex1-public-logo", DefaultAuto, example1(), "public/logo.png", false},
		{"ex1-reports-q3", DefaultAuto, example1(), "reports/q3.pdf", false},
		{"ex2-avatars-u1", DefaultAuto, example2(), "avatars/u1.png", false},
		{"ex2-kyc-passport", DefaultAuto, example2(), "kyc/passport.jpg", false},
		{"ex2-avatars-generated", DefaultAuto, example2(), uuid, true},
		{"ex3-public-drafts", DefaultAuto, example3(), "public/drafts/x.txt", false},
		{"ex3-public-ids", DefaultAuto, example3(), "public/ids/a.png", false},
		{"ex3-kyc-scans", DefaultAuto, example3(), "kyc/u1/scans/a.png", false},
		{"ex3-abc", DefaultAuto, example3(), "a/b/c", false},
		{"default-pii", DefaultPII, example1(), "public/logo.png", false},
		{"default-pii-generated", DefaultPII, example1(), "public/logo.png", true},
		{"all-ceilings", DefaultAuto, []Rule{
			{Match: "x/**", MaxVisibility: vp(backend.Private), PresignDirect: bp(true), PublicCacheTTL: dp(0), MaxBytes: 1536 * 1024, AllowedTypes: []string{"image/*", "image/png"}},
			{Match: "x/y", MaxVisibility: vp(backend.Public), PresignDirect: bp(false), PublicCacheTTL: dp(90 * time.Minute / 2), MaxBytes: 1500, AllowedTypes: []string{"image/png", "text/plain"}, SignedURLMaxTTL: 45 * time.Second},
		}, "x/y", false},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			p, _, err := NewPolicy(tc.def, tc.rules)
			if err != nil {
				t.Fatal(err)
			}
			got := p.Explain(mustKey(t, tc.key), tc.generated)
			path := filepath.Join("testdata", "explain", tc.file+".golden")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path) //nolint:gosec // a fixed test path
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
			if !strings.HasSuffix(got, "\n") {
				t.Error("no trailing newline")
			}
		})
	}
}
