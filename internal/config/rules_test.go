package config

import (
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

const mediaHead = `dev: true
stores:
  media:
    preset: r2
    bucket: media
    region: auto
    access_key_id: AKIDEXAMPLEVALUE
    secret_access_key: SECRETEXAMPLEVALUE
`

func mediaDoc(extra string) string { return mediaHead + extra }

func TestRulesYAML(t *testing.T) {
	c := mustYAML(t, mediaDoc(`    default_classification: auto   # auto | none | internal | pii | sensitive
    rules:
      - match: "public/**"
        visibility: public          # a default, not a ceiling
      - match: "avatars/**"
        classification: pii
        public_cache_ttl: 10m       # at most 1h; default no-store
      - match: "kyc/**"
        classification: sensitive
        signed_url_max_ttl: 5m
        max_bytes: 20MiB
        presign_direct: false
        max_visibility: private
        allowed_types: [image/png, "image/*"]
      - match: "downloads/**"
        public_redirect: true
`))
	p := c.Stores["media"].Policy
	if p == nil {
		t.Fatal("Policy is nil")
	}
	k, err := key.Parse("avatars/u1.png")
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Evaluate(k).Class.Value; got != backend.ClassPII {
		t.Fatalf("class = %v, want PII", got)
	}
	if k, err = key.Parse("downloads/app.zip"); err != nil || !p.MayRedirect(k) {
		t.Fatalf("no redirect under the rule that sets it (%v)", err)
	}
}

func TestRulesYAMLErrors(t *testing.T) {
	r := func(body string) string { return mediaDoc("    rules:\n" + body) }
	cases := []struct {
		name, doc string
		want      []string
	}{
		{"unknown field", r("      - match: a/\n        colour: red\n        visibility: public\n"), []string{"stores.media.rules[1].colour", "unknown field", "line 11"}},
		{"ttl too long", r("      - match: a/\n        public_cache_ttl: 2h\n"), []string{"stores.media.rules[1].public_cache_ttl", "at most 1h", "line 11"}},
		{"rules scalar", mediaDoc("    rules: x\n"), []string{"stores.media.rules", "must be a sequence", "line 9"}},
		{"rule scalar", r("      - x\n"), []string{"stores.media.rules[1]", "must be a mapping", "line 10"}},
		{"visibility case", r("      - match: a/\n        visibility: Public\n"), []string{"stores.media.rules[1].visibility", "line 11"}},
		{"class case", r("      - match: a/\n        classification: PII\n"), []string{"stores.media.rules[1].classification", "line 11"}},
		{"redirect yes", r("      - match: a/\n        public_redirect: yes\n"), []string{"stores.media.rules[1].public_redirect", "true or false", "line 11"}},
		{"redirect without presign", mediaDoc("    capabilities:\n      presign: false\n    rules:\n      - match: b/\n        public_redirect: false\n      - match: a/\n        public_redirect: true\n"), []string{"stores.media.rules[2].public_redirect", "capability presign", "line 15"}},
		{"presign yes", r("      - match: a/\n        presign_direct: yes\n"), []string{"stores.media.rules[1].presign_direct", "true or false", "line 11"}},
		{"max_bytes MB", r("      - match: a/\n        max_bytes: 20MB\n"), []string{"stores.media.rules[1].max_bytes", "line 11"}},
		{"max_bytes fraction", r("      - match: a/\n        max_bytes: 1.5MiB\n"), []string{"stores.media.rules[1].max_bytes", "line 11"}},
		{"max_bytes negative", r("      - match: a/\n        max_bytes: -1\n"), []string{"stores.media.rules[1].max_bytes", "line 11"}},
		{"max_bytes zero", r("      - match: a/\n        max_bytes: 0\n"), []string{"stores.media.rules[1].max_bytes", "line 11", "above 0"}},
		{"max_bytes overflow", r("      - match: a/\n        max_bytes: 9999999999TiB\n"), []string{"stores.media.rules[1].max_bytes", "too large", "line 11"}},
		{"ttl zero", r("      - match: a/\n        signed_url_max_ttl: 0s\n"), []string{"stores.media.rules[1].signed_url_max_ttl", "line 11", "at least 1s"}},
		{"ttl under a second", r("      - match: a/\n        signed_url_max_ttl: 999ms\n"), []string{"stores.media.rules[1].signed_url_max_ttl", "line 11", "at least 1s"}},
		{"ttl negative", r("      - match: a/\n        signed_url_max_ttl: -5m\n"), []string{"stores.media.rules[1].signed_url_max_ttl", "line 11"}},
		{"types scalar", r("      - match: a/\n        allowed_types: image/png\n"), []string{"stores.media.rules[1].allowed_types", "must be a sequence", "line 11"}},
		{"types bad", r("      - match: a/\n        allowed_types: [IMAGE/png]\n"), []string{"stores.media.rules[1].allowed_types", "line 11"}},
		{"sets nothing", r("      - match: a/\n        visibility: public\n      - match: b/\n"), []string{"stores.media.rules[2]", "sets nothing", "line 12"}},
		{"no match", r("      - visibility: public\n"), []string{"stores.media.rules[1].match", "required", "line 10"}},
		{"conflict", r("      - match: \"a/*\"\n        visibility: public\n      - match: \"a/**\"\n        visibility: private\n      - match: \"b/*\"\n        visibility: public\n      - match: \"b/*\"\n        visibility: private\n"),
			[]string{"stores.media.rules: rules "}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadYAML(t, tc.doc)
			if err == nil {
				t.Fatal("want an error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q lacks %q", err, w)
				}
			}
		})
	}
}

func TestRulesConflictText(t *testing.T) {
	doc := mediaDoc("    rules:\n      - match: \"b/*\"\n        visibility: public\n      - match: \"b/*\"\n        visibility: private\n")
	_, err := loadYAML(t, doc)
	if err == nil {
		t.Fatal("want conflict")
	}
	if !strings.Contains(err.Error(), "stores.media.rules: rules 1 and 2 set visibility differently") {
		t.Fatalf("error = %q", err)
	}
}

func TestRulesMaxBytesUnits(t *testing.T) {
	for in, want := range map[string]int64{
		"20MiB": 20971520, "1GiB": 1073741824, "512": 512, "1KiB": 1024, "2TiB": 2 << 40,
	} {
		got, err := parseMaxBytes(in)
		if err != nil || got != want {
			t.Errorf("%s = %d, %v; want %d", in, got, err, want)
		}
	}
	c := mustYAML(t, mediaDoc("    rules:\n      - match: \"a/**\"\n        max_bytes: 20MiB\n"))
	k, _ := key.Parse("a/x")
	if got := c.Stores["media"].Policy.Evaluate(k).MaxBytes.Value; got != 20971520 {
		t.Fatalf("MaxBytes = %d", got)
	}
}

func TestRulesPublicCacheTTLZero(t *testing.T) {
	mustYAML(t, mediaDoc("    rules:\n      - match: a/\n        public_cache_ttl: 0\n"))
}

func TestRulesEnvExpansion(t *testing.T) {
	c := mustYAML(t, mediaDoc("    rules:\n      - match: \"${PFX}\"\n        classification: pii\n"), "PFX=avatars/**")
	k, _ := key.Parse("avatars/x")
	if c.Stores["media"].Policy.Evaluate(k).Class.Value != backend.ClassPII {
		t.Fatal("expansion not applied")
	}
}

func TestRulesEnvRefused(t *testing.T) {
	wantErr(t, "rules can only be set in the config file", with(devEnv(), "RUMBUFS_STORES__FILES__RULES=x")...)
}

func TestDefaultPolicyWhenAbsent(t *testing.T) {
	c, _ := mustLoad(t, devEnv()...)
	p := c.Stores["files"].Policy
	if p == nil || p.Default() != access.DefaultAuto {
		t.Fatalf("policy = %+v", p)
	}
}

func TestDefaultClassification(t *testing.T) {
	c, _ := mustLoad(t, with(devEnv(), "RUMBUFS_STORES__FILES__DEFAULT_CLASSIFICATION=pii")...)
	if got := c.Stores["files"].Policy.Default(); got != access.DefaultPII {
		t.Fatalf("env: %v", got)
	}
	c2 := mustYAML(t, mediaDoc("    default_classification: none\n"))
	if got := c2.Stores["media"].Policy.Default(); got != access.DefaultNone {
		t.Fatalf("yaml: %v", got)
	}
	for _, bad := range []string{"Auto", "secret", ""} {
		wantErr(t, "RUMBUFS_STORES__FILES__DEFAULT_CLASSIFICATION", with(devEnv(), "RUMBUFS_STORES__FILES__DEFAULT_CLASSIFICATION="+bad)...)
	}
	_, err := loadYAML(t, mediaDoc("    default_classification: Auto\n"))
	if err == nil || !strings.Contains(err.Error(), "stores.media.default_classification") {
		t.Fatalf("err = %v", err)
	}
}

func TestRulesWarningsPrefixed(t *testing.T) {
	_, w, err := loadYAMLCfg(t, mediaDoc(`    rules:
      - match: "x/**"
        allowed_types: ["image/*"]
      - match: "x/y/**"
        allowed_types: ["text/plain"]
`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range w {
		if strings.HasPrefix(s, "stores.media: ") {
			got = append(got, s)
		}
	}
	if len(got) != 1 || !strings.Contains(got[0], "rules 1 and 2") {
		t.Fatalf("want exactly one prefixed warning naming rules 1 and 2, got %q (all: %q)", got, w)
	}
}
