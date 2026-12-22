package config

import (
	"bytes"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/auth"
)

func b64(n int, fill byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, n))
}

var (
	hmacVal   = b64(32, 1)
	signVal   = "k1:" + b64(32, 2)
	cursorVal = "c1:" + b64(32, 3)
	akid      = "AKIDEXAMPLEVALUE"
	sak       = "SECRETEXAMPLEVALUE"
)

func noFiles(string) ([]byte, error) { return nil, errors.New("no files") }

func storeEnv() []string {
	return []string{
		"RUMBU_STORES__FILES__PRESET=garage",
		"RUMBU_STORES__FILES__BUCKET=bkt",
		"RUMBU_STORES__FILES__REGION=eu-west-1",
		"RUMBU_STORES__FILES__ACCESS_KEY_ID=" + akid,
		"RUMBU_STORES__FILES__SECRET_ACCESS_KEY=" + sak,
	}
}

func prodEnv() []string {
	return append([]string{
		"RUMBU_LOG_HMAC_KEY=" + hmacVal,
		"RUMBU_SIGNING_KEYS=" + signVal,
		"RUMBU_CURSOR_KEY=" + cursorVal,
	}, storeEnv()...)
}

func devEnv() []string { return append([]string{"RUMBU_DEV=true"}, storeEnv()...) }

func load(t *testing.T, env ...string) (*Config, []string, error) {
	t.Helper()
	return Load(Sources{Environ: env, ReadFile: noFiles, Hostname: "host1"})
}

func mustLoad(t *testing.T, env ...string) (*Config, []string) {
	t.Helper()
	c, w, err := load(t, env...)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c, w
}

func wantErr(t *testing.T, contains string, env ...string) {
	t.Helper()
	_, _, err := load(t, env...)
	if err == nil {
		t.Fatalf("want error containing %q, got nil", contains)
	}
	if !strings.Contains(err.Error(), contains) {
		t.Fatalf("error %q does not contain %q", err, contains)
	}
	for _, s := range []string{hmacVal, signVal, cursorVal, akid, sak} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks a secret: %q", err)
		}
	}
}

func with(env []string, extra ...string) []string { return append(slices.Clone(env), extra...) }

func TestLoadDevMinimal(t *testing.T) {
	c, w := mustLoad(t, devEnv()...)
	if !c.Dev || len(c.SigningKeys) != 1 || c.SigningKeys[0].ID != "dev" || len(c.CursorKeys) != 1 {
		t.Fatalf("dev config wrong: %+v", c)
	}
	if len(c.LogHMACKey.Bytes()) != 32 || len(c.SigningKeys[0].Key.Bytes()) != 32 {
		t.Fatal("generated keys are not 32 bytes")
	}
	want := []string{"RUMBU_LOG_HMAC_KEY", "RUMBU_SIGNING_KEYS", "RUMBU_CURSOR_KEY"}
	if !slices.Equal(c.Generated, want) {
		t.Fatalf("Generated = %v, want %v", c.Generated, want)
	}
	if len(w) < 4 || !strings.Contains(w[0], "development mode") {
		t.Fatalf("warnings = %v", w)
	}
	if st := c.Stores["files"]; st.Bucket != "bkt" || st.Region != "eu-west-1" || st.Endpoint != "" || st.PathStyle {
		t.Fatalf("store = %+v", st)
	}
}

func TestMissingSecretRefusedOutsideDev(t *testing.T) {
	for _, name := range []string{"RUMBU_LOG_HMAC_KEY", "RUMBU_SIGNING_KEYS", "RUMBU_CURSOR_KEY"} {
		t.Run(name, func(t *testing.T) {
			var env []string
			for _, kv := range prodEnv() {
				if !strings.HasPrefix(kv, name+"=") {
					env = append(env, kv)
				}
			}
			wantErr(t, name, env...)
		})
	}
	mustLoad(t, prodEnv()...)
}

func TestValueAndFileRefused(t *testing.T) {
	env := with(prodEnv(), "RUMBU_LOG_HMAC_KEY_FILE=/x")
	wantErr(t, "RUMBU_LOG_HMAC_KEY", env...)
	env = with(prodEnv(), "RUMBU_STORES__FILES__SECRET_ACCESS_KEY_FILE=/x")
	wantErr(t, "RUMBU_STORES__FILES__SECRET_ACCESS_KEY", env...)
}

func TestFileSecretRead(t *testing.T) {
	files := map[string]string{
		"/h": hmacVal + "\n", "/s": signVal, "/c": cursorVal + "\n", "/a": akid + "\n", "/k": sak,
	}
	read := func(p string) ([]byte, error) {
		if v, ok := files[p]; ok {
			return []byte(v), nil
		}
		return nil, errors.New("missing")
	}
	env := []string{
		"RUMBU_LOG_HMAC_KEY_FILE=/h", "RUMBU_SIGNING_KEYS_FILE=/s", "RUMBU_CURSOR_KEY_FILE=/c",
		"RUMBU_STORES__FILES__PRESET=aws", "RUMBU_STORES__FILES__BUCKET=b", "RUMBU_STORES__FILES__REGION=r",
		"RUMBU_STORES__FILES__ACCESS_KEY_ID_FILE=/a", "RUMBU_STORES__FILES__SECRET_ACCESS_KEY_FILE=/k",
	}
	c, _, err := Load(Sources{Environ: env, ReadFile: read, Hostname: "h"})
	if err != nil {
		t.Fatal(err)
	}
	if string(c.Stores["files"].AccessKeyID.Bytes()) != akid {
		t.Fatal("one trailing newline should be trimmed")
	}
	if len(c.CursorKeys) != 1 || c.CursorKeys[0].ID != "c1" {
		t.Fatalf("cursor ring = %+v", c.CursorKeys)
	}
}

func TestFileSecretTrimsOnlyOneNewline(t *testing.T) {
	read := func(string) ([]byte, error) { return []byte("v\n\n"), nil }
	env := []string{"RUMBU_STORES__FILES__ACCESS_KEY_ID_FILE=/a", "RUMBU_STORES__FILES__PRESET=aws", "RUMBU_STORES__FILES__BUCKET=b",
		"RUMBU_STORES__FILES__REGION=r", "RUMBU_STORES__FILES__SECRET_ACCESS_KEY=s", "RUMBU_DEV=true"}
	c, _, err := Load(Sources{Environ: env, ReadFile: read, Hostname: "h"})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Stores["files"].AccessKeyID.Bytes()); got != "v\n" {
		t.Fatalf("got %q", got)
	}
	_, _, err = Load(Sources{Environ: env, ReadFile: noFiles, Hostname: "h"})
	if err == nil || !strings.Contains(err.Error(), "RUMBU_STORES__FILES__ACCESS_KEY_ID_FILE") {
		t.Fatalf("read failure should name the variable: %v", err)
	}
}

func TestUnknownKeyRefused(t *testing.T) {
	for _, name := range []string{
		"RUMBU_STORES__FILES__BUCKETT", "RUMBU_SERVR__ADDR", "RUMBU_FOO",
		"RUMBU_API_KEYS__X__HASH_FILE", "RUMBU_SERVER__ADDR_FILE", "RUMBU_DEV_FILE",
	} {
		wantErr(t, name, with(devEnv(), name+"=x")...)
	}
}

func TestDevValue(t *testing.T) {
	for _, v := range []string{"true", "false"} {
		if _, _, err := load(t, with(prodEnv(), "RUMBU_DEV="+v)...); err != nil {
			t.Fatalf("%s: %v", v, err)
		}
	}
	for _, v := range []string{"1", "TRUE", "yes", ""} {
		wantErr(t, "RUMBU_DEV", with(prodEnv(), "RUMBU_DEV="+v)...)
	}
}

func TestPlainHTTPEndpointRefusedOutsideDev(t *testing.T) {
	wantErr(t, "RUMBU_STORES__FILES__ENDPOINT", with(prodEnv(), "RUMBU_STORES__FILES__ENDPOINT=http://garage:3900")...)
	mustLoad(t, with(prodEnv(), "RUMBU_STORES__FILES__ENDPOINT=https://s3.example.com")...)
	c, _ := mustLoad(t, with(devEnv(), "RUMBU_STORES__FILES__ENDPOINT=http://garage:3900")...)
	if c.Stores["files"].Endpoint != "http://garage:3900" {
		t.Fatal("endpoint lost")
	}
}

func TestDirectTransferSettings(t *testing.T) {
	c, _ := mustLoad(t, devEnv()...)
	if st := c.Stores["files"]; st.PresignEndpoint != "" || st.ReusableUploadURLs {
		t.Errorf("defaults: %q, %v", st.PresignEndpoint, st.ReusableUploadURLs)
	}
	const pe, re = "RUMBU_STORES__FILES__PRESIGN_ENDPOINT", "RUMBU_STORES__FILES__ALLOW_REUSABLE_UPLOAD_URLS"
	c, _ = mustLoad(t, with(prodEnv(), pe+"=https://files.example.com", re+"=true")...)
	if st := c.Stores["files"]; st.PresignEndpoint != "https://files.example.com" || !st.ReusableUploadURLs {
		t.Errorf("set: %q, %v", st.PresignEndpoint, st.ReusableUploadURLs)
	}
	mustLoad(t, with(devEnv(), pe+"=http://localhost:3900")...)
	mustLoad(t, with(devEnv(), pe+"=")...)
	wantErr(t, pe, with(prodEnv(), pe+"=http://files.example.com")...)
	for _, bad := range []string{"files.example.com", "https://x/path", "https://u:p@x"} {
		wantErr(t, pe, with(devEnv(), pe+"="+bad)...)
	}
	wantErr(t, re, with(devEnv(), re+"=yes")...)
	c = mustYAML(t, strings.Replace(twoStores, "  docs:\n", "  docs:\n    presign_endpoint: https://files.example.com\n    allow_reusable_upload_urls: true\n", 1))
	if st := c.Stores["docs"]; st.PresignEndpoint != "https://files.example.com" || !st.ReusableUploadURLs {
		t.Errorf("yaml: %q, %v", st.PresignEndpoint, st.ReusableUploadURLs)
	}
}

func TestEndpointShape(t *testing.T) {
	for _, ok := range []string{"", "https://s3.amazonaws.com", "http://localhost:9000", "https://[::1]:9000"} {
		if _, _, err := load(t, with(devEnv(), "RUMBU_STORES__FILES__ENDPOINT="+ok)...); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"s3.example.com", "ftp://x", "https://", "https://x/path", "https://x/", "https://u:p@x",
		"https://x?a=b", "https://x#f", "https://x:99999999999/", "//x",
	} {
		_, _, err := load(t, with(devEnv(), "RUMBU_STORES__FILES__ENDPOINT="+bad)...)
		if err == nil || !strings.Contains(err.Error(), "RUMBU_STORES__FILES__ENDPOINT") {
			t.Errorf("%q: want error naming the variable, got %v", bad, err)
		} else if strings.Contains(err.Error(), "u:p") {
			t.Errorf("%q: error echoes userinfo", bad)
		}
	}
}

func TestStoreRequiredFields(t *testing.T) {
	for _, f := range []string{"BUCKET", "REGION", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY"} {
		var env []string
		for _, kv := range devEnv() {
			if !strings.HasPrefix(kv, "RUMBU_STORES__FILES__"+f+"=") {
				env = append(env, kv)
			}
		}
		wantErr(t, "RUMBU_STORES__FILES__"+f, env...)
	}
	c, _ := mustLoad(t, with(devEnv(), "RUMBU_STORES__FILES__PATH_STYLE=true")...)
	if !c.Stores["files"].PathStyle {
		t.Fatal("path style")
	}
	wantErr(t, "RUMBU_STORES__FILES__PATH_STYLE", with(devEnv(), "RUMBU_STORES__FILES__PATH_STYLE=1")...)
}

func TestAtLeastOneStore(t *testing.T) {
	wantErr(t, "at least one store is required", "RUMBU_DEV=true")
}

func TestStoreNameFromEnv(t *testing.T) {
	if n, err := NameFromEnv("MY_DOCS"); err != nil || n != "my-docs" {
		t.Fatalf("got %q, %v", n, err)
	}
	for _, bad := range []string{"A___B", "1ABC", "A_", "_A", "", "A__B", strings.Repeat("A", 64)} {
		if n, err := NameFromEnv(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, n)
		}
	}
	wantErr(t, "RUMBU_STORES__1ABC__BUCKET", "RUMBU_DEV=true", "RUMBU_STORES__1ABC__BUCKET=b")
	wantErr(t, "RUMBU_STORES__A___B__BUCKET", "RUMBU_DEV=true", "RUMBU_STORES__A___B__BUCKET=b")
	c, _ := mustLoad(t, "RUMBU_DEV=true", "RUMBU_STORES__MY_DOCS__PRESET=aws", "RUMBU_STORES__MY_DOCS__BUCKET=b", "RUMBU_STORES__MY_DOCS__REGION=r",
		"RUMBU_STORES__MY_DOCS__ACCESS_KEY_ID=a", "RUMBU_STORES__MY_DOCS__SECRET_ACCESS_KEY=s")
	if _, ok := c.Stores["my-docs"]; !ok {
		t.Fatal("store my-docs missing")
	}
}

func genName(r *rand.Rand) string {
	const letters, alnum = "abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	b.WriteByte(letters[r.Intn(len(letters))])
	for n := r.Intn(30); n > 0; n-- {
		if r.Intn(5) == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(alnum[r.Intn(len(alnum))])
	}
	return b.String()
}

func TestStoreNameEnvRoundTrip(t *testing.T) {
	r := rand.New(rand.NewSource(1)) //nolint:gosec // deterministic test data, not security
	seen := map[string]string{}
	for range 5000 {
		n := genName(r)
		if !validName(n) {
			continue
		}
		env := EnvName(n)
		if strings.Contains(env, "__") || strings.HasSuffix(env, "_") {
			t.Fatalf("%q gives ambiguous env %q", n, env)
		}
		back, err := NameFromEnv(env)
		if err != nil || back != n || EnvName(back) != env {
			t.Fatalf("round trip %q -> %q -> %q, %v", n, env, back, err)
		}
		if prev, ok := seen[env]; ok && prev != n {
			t.Fatalf("%q and %q collide on %q", prev, n, env)
		}
		seen[env] = n
	}
	if len(seen) < 1000 {
		t.Fatalf("only %d names generated", len(seen))
	}
}

func TestFieldNamesSingleUnderscore(t *testing.T) {
	for _, want := range []string{"STORES__<NAME>__PRESET", "STORES__<NAME>__CAPABILITIES__CONDITIONAL_COPY", "STORES__<NAME>__MAX_CONNECTIONS",
		"SERVER__TIMEOUTS__WRITE_IDLE", "API_KEYS__<NAME>__STORES"} {
		if fieldTable[want] == nil {
			t.Errorf("field %q missing", want)
		}
	}
	for _, f := range fieldList {
		for _, seg := range strings.Split(f.tmpl, "__") {
			if seg == "" || strings.HasPrefix(seg, "_") || strings.HasSuffix(seg, "_") || strings.Contains(seg, "__") {
				t.Errorf("field %q has bad segment %q", f.tmpl, seg)
			}
		}
	}
}

func TestRing(t *testing.T) {
	k := func(kid string, n int) string { return kid + ":" + b64(n, 7) }
	c, _ := mustLoad(t, with(devEnv(), "RUMBU_SIGNING_KEYS="+k("a", 32)+","+k("b_2x-y", 32)+","+k(strings.Repeat("c", 32), 32))...)
	if len(c.SigningKeys) != 3 || c.SigningKeys[0].ID != "a" || c.SigningKeys[1].ID != "b_2x-y" {
		t.Fatalf("ring = %+v", c.SigningKeys)
	}
	for name, v := range map[string]string{
		"dup":      k("a", 32) + "," + k("a", 32),
		"short":    k("a", 31),
		"long":     k("a", 33),
		"bad kid":  k("a b", 32),
		"dot kid":  k("b.2", 32),
		"long kid": k(strings.Repeat("a", 33), 32),
		"empty":    "",
		"empty el": k("a", 32) + ",",
		"no colon": b64(32, 7),
		"not b64":  "a:!!!",
	} {
		for _, env := range []string{"RUMBU_SIGNING_KEYS", "RUMBU_CURSOR_KEY"} {
			_, _, err := load(t, with(devEnv(), env+"="+v)...)
			if err == nil || !strings.Contains(err.Error(), env) {
				t.Errorf("%s %s: got %v", name, env, err)
			} else if v != "" && strings.Contains(err.Error(), b64(32, 7)) {
				t.Errorf("%s: error leaks key", name)
			}
		}
	}
}

func TestLogHMACKeyMin32Bytes(t *testing.T) {
	mustLoad(t, with(devEnv(), "RUMBU_LOG_HMAC_KEY="+b64(32, 1))...)
	mustLoad(t, with(devEnv(), "RUMBU_LOG_HMAC_KEY="+b64(64, 1))...)
	wantErr(t, "RUMBU_LOG_HMAC_KEY", with(devEnv(), "RUMBU_LOG_HMAC_KEY="+b64(31, 1))...)
	wantErr(t, "RUMBU_LOG_HMAC_KEY", with(devEnv(), "RUMBU_LOG_HMAC_KEY=not*base64")...)
}

func newKey(t *testing.T) (string, string) {
	t.Helper()
	k, stored, err := auth.Generate(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k, stored
}

func TestAPIKeyEntries(t *testing.T) {
	key1, hash1 := newKey(t)
	_, hash2 := newKey(t)
	id1, h1, _ := auth.ParseStored(hash1)
	p := func(name, field, v string) string { return "RUMBU_API_KEYS__" + name + "__" + field + "=" + v }
	good := func(name, hash, scopes, prefixes string) []string {
		return []string{p(name, "HASH", hash), p(name, "SCOPES", scopes), p(name, "PREFIXES", prefixes)}
	}

	c, _ := mustLoad(t, with(devEnv(), good("CI", hash1, "objects:read,objects:write", "a/,b/c")...)...)
	e := c.APIKeys["ci"]
	if e.ID != id1 || e.Hash != h1 || e.All || !slices.Equal(e.Prefixes, []string{"a/", "b/c"}) ||
		!slices.Equal(e.Scopes, []auth.Scope{auth.ObjectsRead, auth.ObjectsWrite}) {
		t.Fatalf("entry = %+v", e)
	}
	c, _ = mustLoad(t, with(devEnv(), good("ADMIN", hash1, "access:write", "*")...)...)
	if e := c.APIKeys["admin"]; !e.All || len(e.Prefixes) != 0 {
		t.Fatalf("entry = %+v", e)
	}
	// Two entries with different ids.
	c, _ = mustLoad(t, with(with(devEnv(), good("A", hash1, "objects:read", "*")...), good("B", hash2, "objects:read", "*")...)...)
	if len(c.APIKeys) != 2 {
		t.Fatal("want two entries")
	}

	cases := []struct {
		name, want string
		env        []string
	}{
		{"raw key", "rumbu apikey new", good("CI", key1, "objects:read", "*")},
		{"bad hash", "RUMBU_API_KEYS__CI__HASH", good("CI", "abc", "objects:read", "*")},
		{"dup id", "RUMBU_API_KEYS__B__HASH", with(good("A", hash1, "objects:read", "*"), good("B", hash1, "objects:read", "*")...)},
		{"unknown scope", "RUMBU_API_KEYS__CI__SCOPES", good("CI", hash1, "objects:read,nope", "*")},
		{"empty scope", "RUMBU_API_KEYS__CI__SCOPES", good("CI", hash1, "objects:read,", "*")},
		{"scope space", "RUMBU_API_KEYS__CI__SCOPES", good("CI", hash1, "objects:read, objects:write", "*")},
		{"empty prefix", "RUMBU_API_KEYS__CI__PREFIXES", good("CI", hash1, "objects:read", "")},
		{"empty element", "RUMBU_API_KEYS__CI__PREFIXES", good("CI", hash1, "objects:read", "a/,")},
		{"star mixed", "RUMBU_API_KEYS__CI__PREFIXES", good("CI", hash1, "objects:read", "*,a/")},
		{"invalid prefix", "RUMBU_API_KEYS__CI__PREFIXES", good("CI", hash1, "objects:read", "a/../b")},
		{"reserved", "RUMBU_API_KEYS__CI__PREFIXES", good("CI", hash1, "objects:read", ".rumbu/probe/")},
		{"no hash", "RUMBU_API_KEYS__CI__HASH", good("CI", hash1, "objects:read", "*")[1:]},
		{"no scopes", "RUMBU_API_KEYS__CI__SCOPES", append(good("CI", hash1, "objects:read", "*")[:1], good("CI", hash1, "x", "*")[2])},
		{"no prefixes", "RUMBU_API_KEYS__CI__PREFIXES", good("CI", hash1, "objects:read", "*")[:2]},
		{"bad name", "RUMBU_API_KEYS__1CI__HASH", good("1CI", hash1, "objects:read", "*")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := load(t, with(devEnv(), tc.env...)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
			if strings.Contains(err.Error(), key1) {
				t.Fatal("error leaks the API key")
			}
		})
	}
}

func TestSecretsNeverPrinted(t *testing.T) {
	c, _ := mustLoad(t, prodEnv()...)
	secrets := []string{hmacVal, b64(32, 2), b64(32, 3), akid, sak}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%v %+v %#v\n", c, c, c)
	fmt.Fprintf(&buf, "%v %+v %#v\n", c.LogHMACKey, c.Stores["files"], c.SigningKeys)
	j, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	buf.Write(j)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("cfg", "config", c, "store", c.Stores["files"], "ring", c.SigningKeys)
	slog.New(slog.NewTextHandler(&buf, nil)).Info("cfg", "config", c)
	out := buf.String()
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Fatalf("output contains a secret value %q", s)
		}
	}
	for _, raw := range [][]byte{bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), []byte(akid), []byte(sak)} {
		if bytes.Contains(buf.Bytes(), raw) {
			t.Fatal("output contains raw secret bytes")
		}
	}
	if !strings.Contains(out, "[redacted]") {
		t.Fatal("expected [redacted] in output")
	}
}

func TestPlainHTTPListenerWarning(t *testing.T) {
	has := func(w []string) bool {
		for _, s := range w {
			if strings.Contains(s, "plain HTTP") {
				return true
			}
		}
		return false
	}
	for addr, want := range map[string]bool{
		":8080": true, "0.0.0.0:8080": true, "10.0.0.1:8080": true,
		"127.0.0.1:8080": false, "[::1]:8080": false, "localhost:8080": false, "127.9.9.9:1": false,
	} {
		_, w := mustLoad(t, with(prodEnv(), "RUMBU_SERVER__ADDR="+addr)...)
		if has(w) != want {
			t.Errorf("%s: warned=%v want %v (%v)", addr, has(w), want, w)
		}
	}
	_, w := mustLoad(t, with(prodEnv(), "RUMBU_SERVER__ADDR=:8080", "RUMBU_SERVER__ALLOW_PLAIN_HTTP=true")...)
	if has(w) {
		t.Errorf("allow set but warned: %v", w)
	}
	wantErr(t, "RUMBU_SERVER__ADDR", with(prodEnv(), "RUMBU_SERVER__ADDR=8080")...)
}

func TestEnvValuesNotExpanded(t *testing.T) {
	env := []string{"RUMBU_DEV=true", "RUMBU_STORES__FILES__PRESET=garage", "RUMBU_STORES__FILES__BUCKET=${HOME}", "RUMBU_STORES__FILES__REGION=r",
		"RUMBU_STORES__FILES__ACCESS_KEY_ID=a", "RUMBU_STORES__FILES__SECRET_ACCESS_KEY=s", "HOME=/root"}
	c, _ := mustLoad(t, env...)
	if c.Stores["files"].Bucket != "${HOME}" {
		t.Fatalf("bucket = %q", c.Stores["files"].Bucket)
	}
}

func TestDefaults(t *testing.T) {
	c, _ := mustLoad(t, devEnv()...)
	if c.Server.Addr != ":8080" || c.Server.AllowPlainHTTP || c.Server.DrainDelay != 0 || c.Server.ShutdownTimeout != 20*time.Second ||
		c.Log.Level != slog.LevelInfo || c.Audit.Replica != "host1" || c.Audit.RawIP ||
		c.Transfer.BufferBudgetMiB != 64 || c.Transfer.MaxConcurrentUploads != 16 || c.Transfer.PartReadTimeout != 60*time.Second {
		t.Fatalf("defaults wrong: %+v", c)
	}
	if len(c.APIKeys) != 0 {
		t.Fatal("no api keys by default")
	}
}

func TestScalars(t *testing.T) {
	c, _ := mustLoad(t, with(devEnv(), "RUMBU_SERVER__DRAIN_DELAY=5s", "RUMBU_SERVER__SHUTDOWN_TIMEOUT=0s", "RUMBU_LOG__LEVEL=debug",
		"RUMBU_AUDIT__REPLICA=r9", "RUMBU_AUDIT__RAW_IP=true", "RUMBU_TRANSFER__BUFFER_BUDGET_MIB=16",
		"RUMBU_TRANSFER__MAX_CONCURRENT_UPLOADS=2", "RUMBU_TRANSFER__PART_READ_TIMEOUT=1m")...)
	if c.Server.DrainDelay != 5*time.Second || c.Server.ShutdownTimeout != 0 || c.Log.Level != slog.LevelDebug ||
		c.Audit.Replica != "r9" || !c.Audit.RawIP || c.Transfer.BufferBudgetMiB != 16 ||
		c.Transfer.MaxConcurrentUploads != 2 || c.Transfer.PartReadTimeout != time.Minute {
		t.Fatalf("scalars wrong: %+v", c)
	}
	for _, kv := range []string{
		"RUMBU_SERVER__DRAIN_DELAY=-1s", "RUMBU_SERVER__DRAIN_DELAY=5", "RUMBU_LOG__LEVEL=INFO", "RUMBU_LOG__LEVEL=warning",
		"RUMBU_TRANSFER__BUFFER_BUDGET_MIB=0", "RUMBU_TRANSFER__BUFFER_BUDGET_MIB=-1", "RUMBU_TRANSFER__BUFFER_BUDGET_MIB=8", "RUMBU_TRANSFER__BUFFER_BUDGET_MIB=15", "RUMBU_TRANSFER__BUFFER_BUDGET_MIB=+4",
		"RUMBU_TRANSFER__MAX_CONCURRENT_UPLOADS=0x10", "RUMBU_TRANSFER__MAX_CONCURRENT_UPLOADS=1.5", "RUMBU_AUDIT__RAW_IP=yes",
		"RUMBU_AUDIT__REPLICA=",
	} {
		name, _, _ := strings.Cut(kv, "=")
		wantErr(t, name, with(devEnv(), kv)...)
	}
}

func TestNonRumbuEnvIgnored(t *testing.T) {
	mustLoad(t, with(devEnv(), "AWS_ACCESS_KEY_ID=x", "HOME=/root", "RUMBUX=1", "rumbu_foo=1")...)
}

func TestEmptyAndNonCanonicalNamesRefused(t *testing.T) {
	_, hash := newKey(t)
	for _, name := range []string{
		"RUMBU_STORES____BUCKET", "RUMBU_API_KEYS____HASH",
		"RUMBU_STORES__files__BUCKET", "RUMBU_STORES__Files__BUCKET", "RUMBU_STORES__A-B__BUCKET",
		"RUMBU_API_KEYS__ci__HASH", "RUMBU_API_KEYS__C-I__SCOPES",
	} {
		_, _, err := load(t, with(devEnv(), name+"="+hash)...)
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: want error naming the variable, got %v", name, err)
		}
	}
	// FILES and files must not merge into one store.
	wantErr(t, "RUMBU_STORES__files__REGION", with(devEnv(), "RUMBU_STORES__files__REGION=x")...)
}

func TestEndpointSchemeCase(t *testing.T) {
	for _, ep := range []string{"HTTP://x", "Http://x", "HTTPS://x"} {
		wantErr(t, "RUMBU_STORES__FILES__ENDPOINT", with(prodEnv(), "RUMBU_STORES__FILES__ENDPOINT="+ep)...)
	}
}

func TestReservedPrefixes(t *testing.T) {
	_, hash := newKey(t)
	env := func(p string) []string {
		return with(devEnv(), "RUMBU_API_KEYS__CI__HASH="+hash, "RUMBU_API_KEYS__CI__SCOPES=objects:read", "RUMBU_API_KEYS__CI__PREFIXES="+p)
	}
	for _, bad := range []string{".", ".r", ".rumbu", ".rumbu/", ".rumbu/x/"} {
		wantErr(t, "RUMBU_API_KEYS__CI__PREFIXES", env(bad)...)
	}
	for _, ok := range []string{".rumbux/", ".config/", "a/.rumbu/"} {
		mustLoad(t, env(ok)...)
	}
}

func TestBufferBudgetFloor(t *testing.T) {
	_, _, err := load(t, with(devEnv(), "RUMBU_TRANSFER__BUFFER_BUDGET_MIB=15")...)
	if err == nil || !strings.Contains(err.Error(), "RUMBU_TRANSFER__BUFFER_BUDGET_MIB") || !strings.Contains(err.Error(), "minimum is 16") {
		t.Fatalf("want an error naming the variable and the minimum, got %v", err)
	}
	c, _ := mustLoad(t, with(devEnv(), "RUMBU_TRANSFER__BUFFER_BUDGET_MIB=16")...)
	if c.Transfer.BufferBudgetMiB != 16 {
		t.Fatal("16 must be accepted")
	}
}
