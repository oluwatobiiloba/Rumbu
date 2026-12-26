package access

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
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
		{"ceiling-pii", DefaultAuto, []Rule{{Match: "a/**", Class: backend.ClassPII, MaxVisibility: vp(backend.Private)}}, "a/x", false},
		{"ceiling-pii-generated", DefaultAuto, []Rule{{Match: "a/**", Class: backend.ClassPII, MaxVisibility: vp(backend.Private)}}, "a/x", true},
		{"ceiling-internal", DefaultAuto, []Rule{{Match: "a/**", Class: backend.ClassInternal, MaxVisibility: vp(backend.Private)}}, "a/x", false},
		{"ceiling-sensitive", DefaultAuto, []Rule{{Match: "a/**", Class: backend.ClassSensitive, MaxVisibility: vp(backend.Private)}}, "a/x", false},
		{"cache-ttl-subsecond", DefaultAuto, []Rule{{Match: "p/**", Visibility: vp(backend.Public), PublicCacheTTL: dp(1500 * time.Millisecond / 2)}}, "p/x", false},
		{"redirect", DefaultAuto, []Rule{{Match: "d/**", Visibility: vp(backend.Public), PublicRedirect: bp(true)}}, "d/x", false},
		{"redirect-private", DefaultAuto, []Rule{{Match: "d/**", PublicRedirect: bp(true)}}, "d/x", false},
		{"redirect-off", DefaultAuto, []Rule{{Match: "d/**", PublicRedirect: bp(true)}, {Match: "d/x/**", PublicRedirect: bp(false)}}, "d/x/y", false},
		{"redirect-class", DefaultAuto, []Rule{{Match: "d/**", Class: backend.ClassInternal, PublicRedirect: bp(true)}}, "d/x", false},
		{"redirect-no-presign", DefaultAuto, []Rule{{Match: "d/**", PresignDirect: bp(false), PublicRedirect: bp(true)}}, "d/x", false},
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

// publicLine returns the value of the `public` line of an explain text, or "".
func publicLine(text string) string {
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "public ") {
			return strings.Fields(l)[1]
		}
	}
	return ""
}

func labelValue(text, label string) string {
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, label+" ") {
			return strings.Fields(l)[1]
		}
	}
	return ""
}

// TestExplainAgreesWithEngine checks Explain's visibility, class and public
// line against DecideWrite and DecideFlip over many rule sets.
func TestExplainAgreesWithEngine(t *testing.T) {
	pub, priv := vp(backend.Public), vp(backend.Private)
	ruleSets := map[string][]Rule{
		"none":            nil,
		"default public":  {{Match: "a/**", Visibility: pub}},
		"default private": {{Match: "a/**", Visibility: priv}},
		"class none":      {{Match: "a/**", Class: backend.ClassNone}},
		"class internal":  {{Match: "a/**", Class: backend.ClassInternal}},
		"class pii":       {{Match: "a/**", Class: backend.ClassPII}},
		"class sensitive": {{Match: "a/**", Class: backend.ClassSensitive}},
		"ceiling":         {{Match: "a/**", MaxVisibility: priv}},
		"ceiling pii":     {{Match: "a/**", MaxVisibility: priv, Class: backend.ClassPII}},
		"ceiling sens":    {{Match: "a/**", MaxVisibility: priv, Class: backend.ClassSensitive}},
		"public ceiling":  {{Match: "a/**", MaxVisibility: pub, Class: backend.ClassPII}},
		"default public pii": {
			{Match: "a/**", Visibility: pub}, {Match: "a/b/**", Class: backend.ClassPII}},
		"default public sens ceiling": {
			{Match: "a/**", Visibility: pub, Class: backend.ClassSensitive}, {Match: "a/b/**", MaxVisibility: priv}},
		"mixed classes": {
			{Match: "a/**", Class: backend.ClassPII}, {Match: "a/*", Class: backend.ClassNone}},
	}
	for name, rules := range ruleSets {
		for _, def := range []DefaultClass{DefaultAuto, DefaultNone, DefaultPII, DefaultSensitive} {
			for _, gen := range []bool{false, true} {
				p, _, err := NewPolicy(def, rules)
				if err != nil {
					t.Fatal(err)
				}
				k := mustKey(t, "a/b/x")
				text := p.Explain(k, gen)
				_, eff, err := p.DecideWrite(k, nil, WriteRequest{Generated: gen})
				if err != nil {
					t.Fatalf("%s: DecideWrite: %v", name, err)
				}
				if got := labelValue(text, "visibility"); got != eff.Visibility.String() {
					t.Errorf("%s/%v/%v: visibility %q, engine %q\n%s", name, def, gen, got, eff.Visibility, text)
				}
				if got := labelValue(text, "classification"); got != eff.Class.String() {
					t.Errorf("%s/%v/%v: class %q, engine %q\n%s", name, def, gen, got, eff.Class, text)
				}
				// A flip of a private object (the same key mark) to public.
				_, _, ferr := p.DecideFlip(k, backend.Meta{KeyGenerated: gen}, AccessChange{Visibility: backend.Public, VisibilitySet: true})
				want := ""
				switch {
				case ferr != nil && p.publicClass(p.Evaluate(k).Class.Value) == backend.ClassSensitive:
					want = "never"
				case errors.Is(ferr, ErrVisibilityAboveCeiling):
					want = "refused"
				case errors.Is(ferr, ErrPublicPIINeedsOpaqueKey):
					want = "refused"
				case ferr != nil:
					t.Fatalf("%s: unexpected flip error %v", name, ferr)
				}
				got := publicLine(text)
				if want == "" {
					if got != "" && got != "allowed" {
						t.Errorf("%s/%v/%v: public line %q but the flip is legal\n%s", name, def, gen, got, text)
					}
				} else if got != want {
					t.Errorf("%s/%v/%v: public line %q, flip error %v\n%s", name, def, gen, got, ferr, text)
				}
				if got == "allowed" && ferr != nil {
					t.Errorf("%s/%v/%v: allowed but the flip fails: %v", name, def, gen, ferr)
				}
			}
		}
	}
}

// TestExplainSubSecondTTL: the public route treats a TTL under 1s as no-store.
func TestExplainSubSecondTTL(t *testing.T) {
	p, _, err := NewPolicy(DefaultAuto, []Rule{{Match: "p/**", Visibility: vp(backend.Public), PublicCacheTTL: dp(750 * time.Millisecond)}})
	if err != nil {
		t.Fatal(err)
	}
	text := p.Explain(mustKey(t, "p/x"), false)
	if got := labelValue(text, "public_cache_ttl"); got != "no-store" {
		t.Fatalf("public_cache_ttl %q\n%s", got, text)
	}
}

// TestExplainWholeSeconds: RumbuFS sends and grants whole seconds.
func TestExplainWholeSeconds(t *testing.T) {
	p, _, err := NewPolicy(DefaultAuto, []Rule{{
		Match: "p/**", Visibility: vp(backend.Public), PublicCacheTTL: dp(1500 * time.Millisecond), SignedURLMaxTTL: 90*time.Second + 999*time.Millisecond,
	}})
	if err != nil {
		t.Fatal(err)
	}
	text := p.Explain(mustKey(t, "p/x"), false)
	if c, s := labelValue(text, "public_cache_ttl"), labelValue(text, "signed_url_max_ttl"); c != "1s" || s != "1m30s" {
		t.Fatalf("public_cache_ttl %q, signed_url_max_ttl %q\n%s", c, s, text)
	}
}

// TestExplainADRExamplesMatchGoldens keeps the ADR text and the goldens equal.
func TestExplainADRExamplesMatchGoldens(t *testing.T) {
	adr, err := os.ReadFile("../../docs/decisions/0010-rule-semantics.md")
	if err != nil {
		t.Fatal(err)
	}
	goldens, err := filepath.Glob("testdata/explain/*.golden")
	if err != nil {
		t.Fatal(err)
	}
	byText := map[string]string{}
	for _, g := range goldens {
		b, err := os.ReadFile(g) //nolint:gosec // a fixed test path
		if err != nil {
			t.Fatal(err)
		}
		byText[string(b)] = g
	}
	blocks := regexp.MustCompile("(?s)```\n\\$ rumbufs policy explain [^\n]*\n(.*?)```").FindAllStringSubmatch(string(adr), -1)
	if len(blocks) != 8 {
		t.Fatalf("found %d ADR example blocks, want 8", len(blocks))
	}
	for _, m := range blocks {
		if _, ok := byText[m[1]]; !ok {
			t.Errorf("ADR example matches no golden:\n%s", m[1])
		}
	}
}
