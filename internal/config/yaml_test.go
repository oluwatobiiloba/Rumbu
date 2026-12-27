package config

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/ratelimit"
)

const cfgPath = "/etc/rumbufs.yaml"

func loadYAMLCfg(t *testing.T, doc string, env ...string) (*Config, []string, error) {
	t.Helper()
	read := func(p string) ([]byte, error) {
		if p == cfgPath {
			return []byte(doc), nil
		}
		return nil, errors.New("no such file")
	}
	return Load(Sources{Environ: env, ReadFile: read, Hostname: "host1", ConfigFile: cfgPath})
}

func loadYAML(t *testing.T, doc string, env ...string) (*Config, error) {
	t.Helper()
	c, _, err := loadYAMLCfg(t, doc, env...)
	return c, err
}

func mustYAML(t *testing.T, doc string, env ...string) *Config {
	t.Helper()
	c, err := loadYAML(t, doc, env...)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

const twoStores = `
dev: true
stores:
  docs:
    preset: garage
    bucket: d
    region: r
    access_key_id: ` + "AKIDEXAMPLEVALUE" + `
    secret_access_key: ` + "SECRETEXAMPLEVALUE" + `
  media:
    preset: aws
    bucket: m
    region: r
    access_key_id: a
    secret_access_key: s
`

func TestYAMLMultiStore(t *testing.T) {
	c := mustYAML(t, twoStores)
	if len(c.Stores) != 2 {
		t.Fatalf("stores = %d", len(c.Stores))
	}
	g, _ := backend.Preset("garage")
	a, _ := backend.Preset("aws")
	if c.Stores["docs"].Caps != g || c.Stores["docs"].Preset != "garage" || c.Stores["media"].Caps != a || c.Stores["media"].Bucket != "m" {
		t.Fatalf("stores = %+v", c.Stores)
	}
	if string(c.Stores["docs"].AccessKeyID.Bytes()) != akid {
		t.Fatal("access key id")
	}
}

func TestYAMLEnvOverrides(t *testing.T) {
	c := mustYAML(t, twoStores, "RUMBUFS_STORES__DOCS__BUCKET=b")
	if c.Stores["docs"].Bucket != "b" || c.Stores["media"].Bucket != "m" {
		t.Fatalf("buckets = %q, %q", c.Stores["docs"].Bucket, c.Stores["media"].Bucket)
	}
	// A store set only in env is created.
	c = mustYAML(t, twoStores, "RUMBUFS_STORES__EXTRA__PRESET=custom", "RUMBUFS_STORES__EXTRA__BUCKET=x", "RUMBUFS_STORES__EXTRA__REGION=r",
		"RUMBUFS_STORES__EXTRA__ACCESS_KEY_ID=a", "RUMBUFS_STORES__EXTRA__SECRET_ACCESS_KEY=s")
	if len(c.Stores) != 3 || c.Stores["extra"].Bucket != "x" {
		t.Fatalf("stores = %+v", c.Stores)
	}
	// An env list replaces the YAML list.
	key1, hash := newKey(t)
	_ = key1
	doc := twoStores + `
api_keys:
  app:
    hash: ` + hash + `
    scopes: [objects:read, objects:write]
    prefixes: ["*"]
    stores: ["*"]
`
	c = mustYAML(t, doc)
	if !slices.Equal(c.APIKeys["app"].Scopes, []auth.Scope{auth.ObjectsRead, auth.ObjectsWrite}) {
		t.Fatalf("scopes = %v", c.APIKeys["app"].Scopes)
	}
	c = mustYAML(t, doc, "RUMBUFS_API_KEYS__APP__SCOPES=objects:delete")
	if !slices.Equal(c.APIKeys["app"].Scopes, []auth.Scope{auth.ObjectsDelete}) {
		t.Fatalf("scopes = %v", c.APIKeys["app"].Scopes)
	}
}

func TestYAMLStrict(t *testing.T) {
	store := func(extra string) string {
		return "dev: true\nstores:\n  docs:\n    preset: garage\n    bucket: b\n    region: r\n    access_key_id: a\n    secret_access_key: s\n" + extra
	}
	key := func(body string) string {
		return twoStores + "api_keys:\n  app:\n    hash: x\n" + body
	}
	cases := []struct {
		name, doc string
		want      []string
	}{
		{"unknown key", "dev: true\nstores:\n  docs:\n    bukcet: b\n", []string{"stores.docs.bukcet", "unknown key", "line 4"}},
		{"unknown top key", "nope: 1\n", []string{"nope", "unknown key"}},
		{"upper key", "DEV: true\n", []string{"unknown key"}},
		{"yes", "dev: yes\n", []string{"must be exactly true or false"}},
		{"anchor", "a: &a 1\n", []string{"anchors and aliases are not allowed"}},
		{"alias", "x: &a {}\ny: *a\n", []string{"anchors and aliases are not allowed"}},
		{"merge", "x: &a {}\ndev:\n  <<: *a\n", []string{"anchors and aliases are not allowed"}},
		{"duplicate", store("") + "    bucket: c\n", []string{"duplicate key", "stores.docs.bucket"}},
		{"two documents", "dev: true\n---\ndev: false\n", []string{"one YAML document"}},
		{"stores scalar", "stores: x\n", []string{"stores", "must be a mapping"}},
		{"seq scalar", strings.Replace(store(""), "bucket: b", "bucket: [a]", 1), []string{"must be a scalar", "stores.docs.bucket"}},
		{"map scalar", strings.Replace(store(""), "bucket: b", "bucket: {a: b}", 1), []string{"must be a scalar"}},
		{"scopes string", key("    scopes: \"objects:read,objects:write\"\n    prefixes: ['*']\n"), []string{"must be a YAML sequence", "api_keys.app.scopes"}},
		{"prefixes string", key("    scopes: [objects:read]\n    prefixes: \"a/\"\n"), []string{"must be a YAML sequence"}},
		{"both forms", store("    secret_access_key_file: /x\n"), []string{"use one"}},
		{"unset var", strings.Replace(store(""), "bucket: b", "bucket: ${UNSET_X}", 1), []string{"UNSET_X is not set", "stores.docs.bucket"}},
		{"unclosed var", strings.Replace(store(""), "bucket: b", "bucket: ${bad", 1), []string{"unclosed"}},
		{"bad store name", "stores:\n  Docs:\n    bucket: b\n", []string{"stores.Docs", "not a valid name"}},
		{"entry scalar", "stores:\n  docs: x\n", []string{"stores.docs", "must be a mapping"}},
		{"bad yaml", "a: [\n", []string{"not valid YAML"}},
		{"unknown capability", store("    capabilities:\n      bogus: true\n"), []string{"stores.docs.capabilities.bogus", "conditional_copy, conditional_put, copy_replace_metadata, double_slash, leading_slash, list_continuation, presign, server_side_copy"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadYAML(t, tc.doc)
			if err == nil {
				t.Fatal("want an error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
			for _, s := range []string{akid, sak} {
				if strings.Contains(err.Error(), s) {
					t.Errorf("error leaks a secret: %q", err)
				}
			}
		})
	}
	t.Run("too large", func(t *testing.T) {
		_, err := loadYAML(t, "#"+strings.Repeat("x", 1<<20)+"\n")
		if err == nil || !strings.Contains(err.Error(), "larger than 1 MiB") {
			t.Fatalf("got %v", err)
		}
		// Exactly 1 MiB is fine.
		doc := twoStores
		doc += "#" + strings.Repeat("x", 1<<20-len(doc)-2) + "\n"
		if len(doc) != 1<<20 {
			t.Fatalf("test doc is %d bytes", len(doc))
		}
		mustYAML(t, doc)
	})
	t.Run("empty file", func(t *testing.T) {
		_, err := loadYAML(t, "", "RUMBUFS_DEV=true")
		if err == nil || !strings.Contains(err.Error(), "at least one store") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestYAMLSecretFile(t *testing.T) {
	doc := strings.Replace(twoStores, "secret_access_key: SECRETEXAMPLEVALUE", "secret_access_key_file: /sak", 1)
	read := func(p string) ([]byte, error) {
		switch p {
		case cfgPath:
			return []byte(doc), nil
		case "/sak":
			return []byte(sak + "\n"), nil
		}
		return nil, errors.New("missing")
	}
	c, _, err := Load(Sources{ReadFile: read, ConfigFile: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	if string(c.Stores["docs"].SecretAccessKey.Bytes()) != sak {
		t.Fatal("secret from file")
	}
}

func TestYAMLEnvExpansion(t *testing.T) {
	doc := strings.Replace(twoStores, "bucket: d", "bucket: pre-${BKT}-post", 1)
	c := mustYAML(t, doc, "BKT=mid")
	if c.Stores["docs"].Bucket != "pre-mid-post" {
		t.Fatalf("bucket = %q", c.Stores["docs"].Bucket)
	}
}

func TestYAMLListWithComma(t *testing.T) {
	_, hash := newKey(t)
	doc := twoStores + "api_keys:\n  app:\n    hash: " + hash + "\n    scopes: [objects:read]\n    prefixes: [\"a,b/\"]\n    stores: [docs]\n"
	c := mustYAML(t, doc)
	if !slices.Equal(c.APIKeys["app"].Prefixes, []string{"a,b/"}) || !slices.Equal(c.APIKeys["app"].Stores, []string{"docs"}) {
		t.Fatalf("entry = %+v", c.APIKeys["app"])
	}
	// The scalar * is accepted for prefixes and stores.
	doc = twoStores + "api_keys:\n  app:\n    hash: " + hash + "\n    scopes: [objects:read]\n    prefixes: \"*\"\n    stores: \"*\"\n"
	if e := mustYAML(t, doc).APIKeys["app"]; !e.All || !e.AllStores {
		t.Fatalf("entry = %+v", e)
	}
}

func TestPresetRequired(t *testing.T) {
	list := "one of aws, b2, custom, garage, gcs, r2, seaweedfs"
	env := []string{"RUMBUFS_DEV=true", "RUMBUFS_STORES__DOCS__BUCKET=b", "RUMBUFS_STORES__DOCS__REGION=r",
		"RUMBUFS_STORES__DOCS__ACCESS_KEY_ID=a", "RUMBUFS_STORES__DOCS__SECRET_ACCESS_KEY=s"}
	wantErr(t, "RUMBUFS_STORES__DOCS__PRESET is required ("+list+")", env...)
	wantErr(t, "aws, b2, custom, garage, gcs, r2, seaweedfs", with(env, "RUMBUFS_STORES__DOCS__PRESET=minio")...)

	doc := strings.Replace(twoStores, "    preset: garage\n", "", 1)
	if _, err := loadYAML(t, doc); err == nil || !strings.Contains(err.Error(), "stores.docs.preset is required ("+list+")") {
		t.Fatalf("got %v", err)
	}
	doc = strings.Replace(twoStores, "preset: garage", "preset: minio", 1)
	if _, err := loadYAML(t, doc); err == nil || !strings.Contains(err.Error(), "stores.docs.preset") || !strings.Contains(err.Error(), "seaweedfs") {
		t.Fatalf("got %v", err)
	}
}

func TestCapabilityOverride(t *testing.T) {
	b2, _ := backend.Preset("b2")
	doc := strings.Replace(twoStores, "preset: aws", "preset: b2\n    capabilities:\n      conditional_copy: true", 1)
	c := mustYAML(t, doc)
	want := b2
	want.ConditionalCopy = true
	if c.Stores["media"].Caps != want {
		t.Fatalf("caps = %+v, want %+v", c.Stores["media"].Caps, want)
	}
	g, _ := backend.Preset("garage")
	g.ConditionalCopy = false
	c = mustYAML(t, twoStores, "RUMBUFS_STORES__DOCS__CAPABILITIES__CONDITIONAL_COPY=false")
	if c.Stores["docs"].Caps != g {
		t.Fatalf("caps = %+v, want %+v", c.Stores["docs"].Caps, g)
	}
	wantErr(t, "CONDITIONAL_COPY, CONDITIONAL_PUT, COPY_REPLACE_METADATA", with(devEnv(), "RUMBUFS_STORES__FILES__CAPABILITIES__BOGUS=true")...)
	wantErr(t, "RUMBUFS_STORES__FILES__CAPABILITIES__CONDITIONAL_COPY", with(devEnv(), "RUMBUFS_STORES__FILES__CAPABILITIES__CONDITIONAL_COPY=1")...)
}

func TestChecksums(t *testing.T) {
	if c, _ := mustLoad(t, devEnv()...); c.Stores["files"].Checksums != "when_required" {
		t.Fatalf("default = %q", c.Stores["files"].Checksums)
	}
	if c, _ := mustLoad(t, with(devEnv(), "RUMBUFS_STORES__FILES__CHECKSUMS=when_supported")...); c.Stores["files"].Checksums != "when_supported" {
		t.Fatal("when_supported")
	}
	wantErr(t, "RUMBUFS_STORES__FILES__CHECKSUMS", with(devEnv(), "RUMBUFS_STORES__FILES__CHECKSUMS=always")...)
}

func TestMaxConnections(t *testing.T) {
	if c, _ := mustLoad(t, devEnv()...); c.Stores["files"].MaxConnections != 64 {
		t.Fatalf("default = %d", c.Stores["files"].MaxConnections)
	}
	if c, _ := mustLoad(t, with(devEnv(), "RUMBUFS_STORES__FILES__MAX_CONNECTIONS=8")...); c.Stores["files"].MaxConnections != 8 {
		t.Fatal("8")
	}
	wantErr(t, "RUMBUFS_STORES__FILES__MAX_CONNECTIONS", with(devEnv(), "RUMBUFS_STORES__FILES__MAX_CONNECTIONS=0")...)
}

func TestTimeouts(t *testing.T) {
	c, _ := mustLoad(t, devEnv()...)
	want := Timeouts{List: 30 * time.Second, Object: 30 * time.Second, Copy: 5 * time.Minute, BatchDelete: 2 * time.Minute, WriteIdle: 60 * time.Second}
	if c.Server.Timeouts != want {
		t.Fatalf("defaults = %+v", c.Server.Timeouts)
	}
	c, _ = mustLoad(t, with(devEnv(), "RUMBUFS_SERVER__TIMEOUTS__COPY=10m", "RUMBUFS_SERVER__TIMEOUTS__WRITE_IDLE=5s")...)
	if c.Server.Timeouts.Copy != 10*time.Minute || c.Server.Timeouts.WriteIdle != 5*time.Second {
		t.Fatalf("timeouts = %+v", c.Server.Timeouts)
	}
	for _, n := range []string{"LIST", "OBJECT", "COPY", "BATCH_DELETE", "WRITE_IDLE"} {
		for _, v := range []string{"0s", "-1s", "5"} {
			wantErr(t, "RUMBUFS_SERVER__TIMEOUTS__"+n, with(devEnv(), "RUMBUFS_SERVER__TIMEOUTS__"+n+"="+v)...)
		}
	}
	c = mustYAML(t, twoStores+"server:\n  timeouts:\n    list: 7s\n")
	if c.Server.Timeouts.List != 7*time.Second {
		t.Fatalf("yaml timeout = %v", c.Server.Timeouts.List)
	}
}

func TestAPIKeyStores(t *testing.T) {
	_, hash := newKey(t)
	p := func(f, v string) string { return "RUMBUFS_API_KEYS__APP__" + f + "=" + v }
	key := []string{p("HASH", hash), p("SCOPES", "objects:read"), p("PREFIXES", "*")}
	second := []string{"RUMBUFS_STORES__OTHER__PRESET=aws", "RUMBUFS_STORES__OTHER__BUCKET=b", "RUMBUFS_STORES__OTHER__REGION=r",
		"RUMBUFS_STORES__OTHER__ACCESS_KEY_ID=a", "RUMBUFS_STORES__OTHER__SECRET_ACCESS_KEY=s"}
	two := with(with(devEnv(), second...), key...)

	wantErr(t, "RUMBUFS_API_KEYS__APP__STORES is required when more than one store is configured", two...)
	c, _ := mustLoad(t, with(devEnv(), key...)...)
	if e := c.APIKeys["app"]; !slices.Equal(e.Stores, []string{"files"}) || e.AllStores {
		t.Fatalf("entry = %+v", e)
	}
	c, _ = mustLoad(t, with(two, p("STORES", "*"))...)
	if e := c.APIKeys["app"]; !e.AllStores || len(e.Stores) != 0 {
		t.Fatalf("entry = %+v", e)
	}
	c, _ = mustLoad(t, with(two, p("STORES", "other,files"))...)
	if e := c.APIKeys["app"]; !slices.Equal(e.Stores, []string{"other", "files"}) {
		t.Fatalf("entry = %+v", e)
	}
	wantErr(t, "RUMBUFS_API_KEYS__APP__STORES element 2", with(two, p("STORES", "files,nope"))...)
	wantErr(t, "RUMBUFS_API_KEYS__APP__STORES", with(two, p("STORES", "*,files"))...)

	doc := twoStores + "api_keys:\n  app:\n    hash: " + hash + "\n    scopes: [objects:read]\n    prefixes: ['*']\n    stores: [docs]\n"
	if e := mustYAML(t, doc).APIKeys["app"]; !slices.Equal(e.Stores, []string{"docs"}) {
		t.Fatalf("entry = %+v", e)
	}
	doc = strings.Replace(doc, "    stores: [docs]\n", "", 1)
	if _, err := loadYAML(t, doc); err == nil || !strings.Contains(err.Error(), "api_keys.app.stores is required when more than one store is configured") {
		t.Fatalf("got %v", err)
	}
}

func TestAPIKeyPrefixWarning(t *testing.T) {
	_, hash := newKey(t)
	env := func(prefixes string) []string {
		return with(devEnv(), "RUMBUFS_API_KEYS__APP__HASH="+hash, "RUMBUFS_API_KEYS__APP__SCOPES=objects:read", "RUMBUFS_API_KEYS__APP__PREFIXES="+prefixes)
	}
	_, w := mustLoad(t, env("docs")...)
	found := false
	for _, s := range w {
		if strings.Contains(s, "RUMBUFS_API_KEYS__APP__PREFIXES element 1 has no trailing /") && strings.Contains(s, "byte prefix") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings = %q", w)
	}
	_, w = mustLoad(t, env("docs/")...)
	for _, s := range w {
		if strings.Contains(s, "trailing /") {
			t.Fatalf("unexpected warning %q", s)
		}
	}
}

func TestConfigFileFlagWins(t *testing.T) {
	var read []string
	rf := func(p string) ([]byte, error) {
		read = append(read, p)
		return []byte(twoStores), nil
	}
	if _, _, err := Load(Sources{Environ: []string{"RUMBUFS_CONFIG=/env.yaml"}, ReadFile: rf, ConfigFile: "/flag.yaml"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(read, []string{"/flag.yaml"}) {
		t.Fatalf("read %q", read)
	}
	read = nil
	if _, _, err := Load(Sources{Environ: []string{"RUMBUFS_CONFIG=/env.yaml"}, ReadFile: rf}); err != nil || !slices.Equal(read, []string{"/env.yaml"}) {
		t.Fatalf("read %q, %v", read, err)
	}
	if _, _, err := Load(Sources{Environ: []string{"RUMBUFS_CONFIG="}, ReadFile: rf}); err == nil {
		t.Fatal("an empty RUMBUFS_CONFIG should be refused")
	}
	if _, _, err := Load(Sources{ReadFile: noFiles, ConfigFile: "/missing.yaml"}); err == nil || !strings.Contains(err.Error(), "cannot read the config file") {
		t.Fatalf("got %v", err)
	}
}

func TestPublicConfig(t *testing.T) {
	c, _ := mustLoad(t, devEnv()...)
	if c.Public.RateLimit != (ratelimit.Config{PerSecond: 50, Burst: 100, Clients: 10000}) ||
		c.Public.NegativeTTL != 5*time.Second || c.Public.NegativeEntries != 10000 {
		t.Fatalf("defaults = %+v", c.Public)
	}
	if len(c.Server.TrustedProxies) != 0 || c.Server.ClientIPHeader != "X-Forwarded-For" {
		t.Fatalf("server defaults = %+v", c.Server)
	}

	c, _ = mustLoad(t, with(devEnv(),
		"RUMBUFS_PUBLIC__RATE_LIMIT__PER_SECOND=2.5", "RUMBUFS_PUBLIC__RATE_LIMIT__BURST=7", "RUMBUFS_PUBLIC__RATE_LIMIT__CLIENTS=9",
		"RUMBUFS_PUBLIC__NEGATIVE_CACHE__TTL=0s", "RUMBUFS_PUBLIC__NEGATIVE_CACHE__ENTRIES=3",
		"RUMBUFS_SERVER__TRUSTED_PROXIES=10.0.0.0/8, 192.0.2.7,2001:db8::1", "RUMBUFS_SERVER__CLIENT_IP_HEADER=x-real-ip")...)
	if c.Public.RateLimit != (ratelimit.Config{PerSecond: 2.5, Burst: 7, Clients: 9}) || c.Public.NegativeTTL != 0 || c.Public.NegativeEntries != 3 {
		t.Fatalf("env = %+v", c.Public)
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.7/32"), netip.MustParsePrefix("2001:db8::1/128")}
	if !slices.Equal(c.Server.TrustedProxies, want) || c.Server.ClientIPHeader != "x-real-ip" {
		t.Fatalf("server = %+v", c.Server)
	}

	c = mustYAML(t, twoStores+"server:\n  trusted_proxies: [10.1.2.3/8]\n  client_ip_header: X-Real-IP\npublic:\n  rate_limit:\n    per_second: 5\n    burst: 6\n    clients: 7\n  negative_cache:\n    ttl: 1m\n    entries: 8\n")
	if !slices.Equal(c.Server.TrustedProxies, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}) ||
		c.Public.RateLimit != (ratelimit.Config{PerSecond: 5, Burst: 6, Clients: 7}) || c.Public.NegativeTTL != time.Minute || c.Public.NegativeEntries != 8 {
		t.Fatalf("yaml = %+v %+v", c.Server, c.Public)
	}
}

func TestPublicConfigRefused(t *testing.T) {
	for _, tc := range [][2]string{
		{"RUMBUFS_PUBLIC__RATE_LIMIT__PER_SECOND", "0"},
		{"RUMBUFS_PUBLIC__RATE_LIMIT__PER_SECOND", "-1"},
		{"RUMBUFS_PUBLIC__RATE_LIMIT__PER_SECOND", "NaN"},
		{"RUMBUFS_PUBLIC__RATE_LIMIT__PER_SECOND", "Inf"},
		{"RUMBUFS_PUBLIC__RATE_LIMIT__BURST", "0"},
		{"RUMBUFS_PUBLIC__RATE_LIMIT__CLIENTS", "0"},
		{"RUMBUFS_PUBLIC__NEGATIVE_CACHE__TTL", "-1s"},
		{"RUMBUFS_PUBLIC__NEGATIVE_CACHE__TTL", "5"},
		{"RUMBUFS_PUBLIC__NEGATIVE_CACHE__ENTRIES", "0"},
		{"RUMBUFS_SERVER__CLIENT_IP_HEADER", "Forwarded"},
		{"RUMBUFS_SERVER__CLIENT_IP_HEADER", "FORWARDED"},
		{"RUMBUFS_SERVER__CLIENT_IP_HEADER", "bad header"},
		{"RUMBUFS_SERVER__CLIENT_IP_HEADER", ""},
		{"RUMBUFS_SERVER__TRUSTED_PROXIES", "nonsense"},
		{"RUMBUFS_SERVER__TRUSTED_PROXIES", "10.0.0.0/8,"},
		{"RUMBUFS_SERVER__TRUSTED_PROXIES", "10.0.0.0/33"},
	} {
		wantErr(t, tc[0], with(devEnv(), tc[0]+"="+tc[1])...)
	}
	for _, y := range []string{
		"server:\n  trusted_proxies: [nonsense]\n",
		"server:\n  client_ip_header: Forwarded\n",
		"public:\n  rate_limit:\n    per_second: 0\n",
		"public:\n  rate_limit:\n    burst: 0\n",
		"public:\n  negative_cache:\n    ttl: -1s\n",
	} {
		if _, err := loadYAML(t, twoStores+y); err == nil {
			t.Errorf("accepted %q", y)
		}
	}
}

func TestParseProxyMappedPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"::ffff:10.0.0.0/104": "10.0.0.0/8",
		"::ffff:10.1.2.3/128": "10.1.2.3/32",
		"::ffff:10.0.0.7":     "10.0.0.7/32",
	} {
		p, err := parseProxy(in)
		if err != nil || p != netip.MustParsePrefix(want) {
			t.Errorf("%s: got %v, %v; want %s", in, p, err, want)
		}
	}
	_, err := parseProxy("::ffff:0:0/80")
	if err == nil || !strings.Contains(err.Error(), "96") {
		t.Errorf("short mapped prefix: %v", err)
	}
}

// TestExpandedValuesNeverShown: a secret that a ${VAR} reference brings into
// the wrong setting appears in no error and no warning, whatever the setting.
func TestExpandedValuesNeverShown(t *testing.T) {
	const canary = `s3cr3t"\\canary`
	env := []string{"CANARY=" + canary, "SHORT=s3cr3t"}
	refused := 0
	for _, f := range fieldList {
		path := strings.Split(strings.ToLower(strings.Replace(f.tmpl, "<NAME>", "docs", 1)), "__")
		leaf := len(path) - 1
		forms := []string{path[leaf]}
		if f.file {
			forms = append(forms, path[leaf]+"_file")
		}
		for _, name := range forms {
			var doc strings.Builder
			for i, p := range path[:leaf] {
				doc.WriteString(strings.Repeat("  ", i) + p + ":\n")
			}
			value := `"x${SHORT}y ${CANARY}"`
			if f.list && name == path[leaf] {
				value = "[" + value + "]"
			}
			doc.WriteString(strings.Repeat("  ", leaf) + name + ": " + value + "\n")
			_, warns, err := loadYAMLCfg(t, doc.String(), env...)
			if err == nil {
				t.Errorf("%s: no error", f.tmpl)
				continue
			}
			if out := err.Error() + strings.Join(warns, "\n"); strings.Contains(out, "s3cr3t") || strings.Contains(out, "canary") {
				t.Errorf("%s: %s", name, out)
			}
			if strings.Contains(err.Error(), "${CANARY}") {
				refused++
			}
		}
	}
	if refused < 10 { // the message still says where the value came from.
		t.Errorf("%d errors name the reference", refused)
	}

	for _, field := range ruleFields {
		_, _, err := loadYAMLCfg(t, "stores:\n  docs:\n    rules:\n      - "+field+": ${CANARY}\n", env...)
		if err == nil || strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("rule %s: %v", field, err)
		}
	}

	// A value written in the file itself is still shown.
	if _, err := loadYAML(t, "server:\n  addr: nonsense\n", env...); err == nil || !strings.Contains(err.Error(), `"nonsense"`) {
		t.Errorf("err = %v", err)
	}
}

// TestExpandedFilePathNotShown: the error of a file that cannot be read names
// its path, which may come from a reference as well.
func TestExpandedFilePathNotShown(t *testing.T) {
	doc := "stores:\n  docs:\n    secret_access_key_file: /run/${P}\n"
	read := func(name string) ([]byte, error) {
		if name == cfgPath {
			return []byte(doc), nil
		}
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	_, _, err := Load(Sources{Environ: []string{"P=s3cr3t"}, ReadFile: read, ConfigFile: cfgPath})
	if err == nil || strings.Contains(err.Error(), "s3cr3t") || !strings.Contains(err.Error(), `"/run/${P}"`) {
		t.Errorf("err = %v", err)
	}
}

// TestExpandedValueInWarning: a warning hides it too.
func TestExpandedValueInWarning(t *testing.T) {
	_, hash := newKey(t)
	doc := twoStores + "api_keys:\n  app:\n    hash: \"" + hash + "\"\n    scopes: [\"objects:read\"]\n    prefixes: [\"${P}\"]\n    stores: \"*\"\n"
	_, warns, err := loadYAMLCfg(t, doc, "P=s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(warns, "\n")
	if strings.Contains(all, "s3cr3t") || !strings.Contains(all, "${P}") {
		t.Errorf("warnings = %s", all)
	}
}

// TestLongValuesNotShown: a refused value long enough to be a secret is not
// repeated, whatever the setting and wherever it came from. A short one is,
// so that a typing error can be seen.
func TestLongValuesNotShown(t *testing.T) {
	const canary = `canary-7f3a9c2e51d04b"\\-secret`
	refused := 0
	for _, f := range fieldList {
		name := envPrefix + strings.Replace(f.tmpl, "<NAME>", "DOCS", 1)
		_, warns, err := Load(Sources{Environ: []string{name + "=" + canary}})
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if out := err.Error() + strings.Join(warns, "\n"); strings.Contains(out, "canary") {
			t.Errorf("%s: %s", name, out)
		}
		if strings.Contains(err.Error(), "bytes") && !strings.Contains(err.Error(), "32 bytes") {
			refused++
		}
	}
	if refused < 10 {
		t.Errorf("%d errors give the length", refused)
	}
	for _, field := range ruleFields {
		doc := "stores:\n  docs:\n    rules:\n      - " + field + ": '" + canary + "'\n"
		if _, _, err := loadYAMLCfg(t, doc); err == nil || strings.Contains(err.Error(), "canary") {
			t.Errorf("rule %s: %v", field, err)
		}
	}
	if _, _, err := Load(Sources{Environ: []string{"RUMBUFS_DEV=ture"}}); err == nil || !strings.Contains(err.Error(), `got "ture"`) {
		t.Errorf("a short value: %v", err)
	}
	digits := strings.Repeat("9", 40)
	if _, _, err := loadYAMLCfg(t, "stores:\n  docs:\n    rules:\n      - max_bytes: "+digits+"\n"); err == nil || strings.Contains(err.Error(), digits) {
		t.Errorf("a long number: %v", err)
	}
}

// TestMisplacedSecretsNotShown: a secret in the wrong setting may be accepted
// there, or be taken for a file name. Neither an error nor a warning repeats it.
func TestMisplacedSecretsNotShown(t *testing.T) {
	key := strings.Repeat("Qk9HVVM", 6) + "A=" // 44 characters, as 32 bytes in base64
	valid := append(prodEnv(), "RUMBUFS_API_KEYS__FILES__HASH=aaaaaaaaaaaa:sha256:"+strings.Repeat("0", 64),
		"RUMBUFS_API_KEYS__FILES__SCOPES=objects:read", "RUMBUFS_API_KEYS__FILES__PREFIXES=*")
	if _, _, err := load(t, valid...); err != nil {
		t.Fatal(err)
	}
	loaded := 0
	for _, secret := range []string{
		"wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYab",    // an S3 secret
		"/JalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKE/",    // one that looks like a path
		"rmb_planted00001_" + strings.Repeat("x", 43), // an API key
		key, "k1:" + key, "k1:" + key + ",k2:" + key,
	} {
		for _, f := range fieldList {
			for _, suffix := range []string{"", "_FILE"} {
				if suffix != "" && !f.file {
					continue
				}
				name := envPrefix + strings.Replace(f.tmpl, "<NAME>", "FILES", 1)
				var env []string
				for _, kv := range valid {
					if !strings.HasPrefix(kv, name+"=") {
						env = append(env, kv)
					}
				}
				_, warns, err := Load(Sources{Environ: append(env, name+suffix+"="+secret), ReadFile: os.ReadFile})
				out := strings.Join(warns, "\n")
				if err != nil {
					out += err.Error()
				} else {
					loaded++
				}
				for part := range strings.SplitSeq(secret, ",") {
					if strings.Contains(out, part) || strings.Contains(out, strings.TrimPrefix(part, "k1:")) {
						t.Errorf("%s%s shows it: %s", name, suffix, out)
						break
					}
				}
			}
		}
	}
	const planted = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYab"
	if _, _, err := Load(Sources{Environ: append(valid, "RUMBUFS_CONFIG="+planted), ReadFile: os.ReadFile}); err == nil || strings.Contains(err.Error(), planted) || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("RUMBUFS_CONFIG: %v", err)
	}
	if loaded < 10 {
		t.Errorf("only %d of these configurations loaded", loaded)
	}
}

// TestRuleForOtherName: on a store that reads "//" as "/", a rule written with
// "//" would look like protection and match nothing.
func TestRuleForOtherName(t *testing.T) {
	doc := func(preset, match, more string) string {
		return "dev: true\nstores:\n  docs:\n    preset: " + preset + "\n    bucket: b\n    region: r\n    access_key_id: a\n    secret_access_key: s\n" +
			more + "    rules:\n      - match: 'ok/**'\n        max_visibility: private\n      - match: '" + match + "'\n        max_visibility: private\n"
	}
	for _, match := range []string{"kyc//ids/**", `kyc\ids/**`, "**/x//y"} {
		_, err := loadYAML(t, doc("seaweedfs", match, ""))
		if err == nil {
			t.Errorf("%s: accepted", match)
			continue
		}
		for _, want := range []string{"stores.docs.rules[2].match", "line 12", "reads them as"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: error %q does not contain %q", match, err, want)
			}
		}
		mustYAML(t, doc("garage", match, ""))
		mustYAML(t, doc("seaweedfs", match, "    capabilities:\n      double_slash: true\n"))
	}
	mustYAML(t, doc("seaweedfs", "kyc/ids/**", ""))
}
