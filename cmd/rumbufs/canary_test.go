package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/auth"
)

// The secrets of a deployment, each with its own marker.
const (
	canaryAKID    = "AKIDCANARY0000000001"
	canarySecret  = "canary-secret-access-key-7f3a9c2e51d04b"
	canarySigning = "canary-signing-key-0123456789abc"
	canaryCursor  = "canary-cursor-key--0123456789abc"
	canaryLog     = "canary-log-hmac-key-0123456789ab"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// trail collects what a run gave away: every response, and the markers that
// must not be in it.
type trail struct {
	t       *testing.T
	n       *node
	ops     map[string]bool
	markers map[string]string // what it is -> the text to look for
	answers []answer
}

type answer struct {
	what   string
	header http.Header
	body   []byte
	grants []string // the markers this answer returns on purpose
}

func (tr *trail) send(op, method, target string, body []byte, hdr ...string) (status int, answered []byte) {
	tr.t.Helper()
	if !strings.HasPrefix(target, "http") {
		target = tr.n.url(target)
	}
	r, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		tr.t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+tr.n.apiKey)
	r.Header.Set("Content-Type", "application/json")
	// None of these says anything about where the store is.
	r.Host = "evil.example"
	for _, h := range []string{"X-Forwarded-Host", "X-Forwarded-Server", "X-Original-Host", "X-Host"} {
		r.Header.Set(h, "evil.example")
	}
	r.Header.Set("Forwarded", "host=evil.example;proto=http")
	for i := 0; i+1 < len(hdr); i += 2 {
		if r.Header.Set(hdr[i], hdr[i+1]); hdr[i+1] == "" {
			r.Header.Del(hdr[i])
		}
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		tr.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		tr.t.Fatal(err)
	}
	tr.answers = append(tr.answers, answer{what: fmt.Sprintf("%s: %s %d", op, method, resp.StatusCode), header: resp.Header, body: b})
	return resp.StatusCode, b
}

// ok sends one request of an operation that must succeed.
func (tr *trail) ok(op, method, target, body string, hdr ...string) map[string]any {
	tr.t.Helper()
	status, b := tr.send(op, method, target, []byte(body), hdr...)
	if status >= 300 {
		tr.t.Fatalf("%s = %d %s", op, status, b)
	}
	tr.ops[op] = true
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

// grant names a secret that the last answer returned on purpose. Only a piece
// from the middle is looked for, so that a cut or altered copy counts too.
func (tr *trail) grant(what string, v any) string {
	tr.t.Helper()
	s, _ := v.(string)
	if len(s) < 40 {
		tr.t.Fatalf("no %s in the answer", what)
	}
	what = fmt.Sprintf("%s %d", what, len(tr.markers))
	tr.markers[what] = s[len(s)/2-16 : len(s)/2+16]
	last := &tr.answers[len(tr.answers)-1]
	last.grants = append(last.grants, what)
	return s
}

// signed is grant for a presigned URL: its signature is the secret, and the
// access key ID is part of every S3 URL.
func (tr *trail) signed(v any, host string) string {
	tr.t.Helper()
	s, _ := v.(string)
	u, err := url.Parse(s)
	if err != nil || u.Host != host {
		tr.t.Fatalf("presigned for %q (%v), want %q", u.Host, err, host)
	}
	tr.grant("presigned signature", u.Query().Get("X-Amz-Signature"))
	last := &tr.answers[len(tr.answers)-1]
	last.grants = append(last.grants, "access key ID")
	return s
}

// upload sends a presigned request straight to the store, as a browser does.
func upload(t *testing.T, method, target string, headers any, body string) string {
	t.Helper()
	r, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := headers.(map[string]any)
	for n, v := range m {
		r.Header.Set(n, v.(string))
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("direct %s = %d", method, resp.StatusCode)
	}
	return resp.Header.Get("ETag")
}

// TestCanarySecrets runs a server whose every secret holds a marker, through
// every operation of the contract, a store that fails and a client that puts
// secrets where they do not belong. No marker may appear in a log line, an
// audit line, a metric, a header or a body, except where the API returns that
// secret on purpose. The same run proves that no request changes which host
// RumbuFS calls.
func TestCanarySecrets(t *testing.T) {
	apiKey, stored, err := auth.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wire := newS3Wire(t)
	host := strings.TrimPrefix(wire.URL, "http://")
	// A store that refuses, and repeats in its answer what it was sent.
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Amz-Request-Id", canarySecret)
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, "<Error><Code>AccessDenied</Code><Message>%s %s %s</Message></Error>", canarySecret, r.Header.Get("Authorization"), r.URL) //nolint:gosec // the test wants the echo.
	}))
	t.Cleanup(down.Close)

	env := []string{
		"RUMBUFS_DEV=true", "RUMBUFS_SERVER__ADDR=127.0.0.1:0", "RUMBUFS_LOG__LEVEL=debug",
		"RUMBUFS_LOG_HMAC_KEY=" + b64(canaryLog), "RUMBUFS_SIGNING_KEYS=k1:" + b64(canarySigning), "RUMBUFS_CURSOR_KEY=k1:" + b64(canaryCursor),
		"RUMBUFS_API_KEYS__TEST__HASH=" + stored, "RUMBUFS_API_KEYS__TEST__PREFIXES=*", "RUMBUFS_API_KEYS__TEST__STORES=files,down",
		"RUMBUFS_API_KEYS__TEST__SCOPES=objects:read,objects:write,objects:delete,access:write",
	}
	for name, endpoint := range map[string]string{"FILES": wire.URL, "DOWN": down.URL} {
		p := "RUMBUFS_STORES__" + name + "__"
		env = append(env, p+"PRESET=aws", p+"BUCKET="+wireBucket, p+"REGION=eu-west-1", p+"ENDPOINT="+endpoint, p+"PATH_STYLE=true",
			p+"ACCESS_KEY_ID="+canaryAKID, p+"SECRET_ACCESS_KEY="+canarySecret)
	}
	n := &node{apiKey: apiKey, out: &syncBuf{}, errOut: &syncBuf{}, done: make(chan int, 1)}
	n.launch(t, env, nil)
	secret := strings.Split(apiKey, "_")[2]
	tr := &trail{t: t, n: n, ops: map[string]bool{}, markers: map[string]string{
		"access key ID": canaryAKID, "secret access key": canarySecret, "API key": secret, "API key hash": strings.Split(stored, ":")[2],
		"signing key": canarySigning, "signing key (base64)": b64(canarySigning), "cursor key": canaryCursor, "cursor key (base64)": b64(canaryCursor),
		"log key": canaryLog, "log key (base64)": b64(canaryLog),
	}}

	const v1, obj = "/v1/stores/files/", "/v1/stores/files/objects/"
	put, post, get := http.MethodPut, http.MethodPost, http.MethodGet
	// Every operation succeeds once.
	tr.ok("putObject", put, obj+"a.txt", "hello", "Content-Type", "text/plain")
	tr.ok("putObject", put, obj+"none.txt", "hello", "Content-Type", "text/plain", "Rumbufs-Classification", "none")
	tr.ok("putObject", put, obj+"pub.txt", "hello", "Content-Type", "text/plain", "Rumbufs-Classification", "none", "Rumbufs-Visibility", "public")
	tr.ok("putObject", put, obj+"big.bin", strings.Repeat("x", 9<<20))
	tr.ok("getObject", get, obj+"a.txt", "", "Range", "bytes=1-2")
	tr.ok("headObject", http.MethodHead, obj+"a.txt", "")
	tr.ok("patchObjectMetadata", http.MethodPatch, obj+"a.txt", `{"cache_control":"no-cache"}`)
	page := tr.ok("listObjects", get, v1+"objects?limit=1&include=access", "")
	tr.ok("listObjects", get, v1+"objects?limit=1&include=access&cursor="+url.QueryEscape(fmt.Sprint(page["next_cursor"])), "")
	tr.ok("createObject", post, v1+"objects?prefix=in/", "hello", "Content-Type", "text/plain")
	tr.ok("copyObject", post, v1+"copy", `{"source_key":"a.txt","destination_key":"http://evil.example/b.txt"}`)
	tr.ok("moveObject", post, v1+"move", `{"source_key":"http://evil.example/b.txt","destination_key":"@evil.example/c.txt"}`)
	tr.ok("getObjectAccess", get, v1+"access/a.txt", "")
	tr.ok("patchObjectAccess", http.MethodPatch, v1+"access/none.txt", `{"visibility":"public"}`)
	tr.ok("batchDeleteObjects", post, v1+"batch-delete", `{"keys":["@evil.example/c.txt"]}`)
	tr.ok("deleteObject", http.MethodDelete, obj+"big.bin", "")

	d := tr.ok("presignPut", post, v1+"presign/put", `{"key":"direct.txt","size":5,"content_type":"text/plain"}`)
	directToken := tr.grant("upload token", d["upload_token"])
	upload(t, put, tr.signed(d["url"], host), d["headers"], "hello")
	tr.ok("completeUpload", post, "/v1/u/"+directToken+"/complete", "", "Authorization", "")
	g := tr.ok("presignGet", post, v1+"presign/get", `{"key":"none.txt"}`)
	upload(t, get, tr.signed(g["url"], host), g["headers"], "")

	mp := tr.ok("createMultipart", post, v1+"multipart", `{"key":"multi.bin","size":5}`)
	multiToken := tr.grant("upload token", mp["upload_token"])
	parts := tr.ok("getMultipartPartUrls", post, "/v1/u/"+multiToken+"/parts", `{"part_numbers":[1]}`, "Authorization", "")
	p1 := parts["parts"].([]any)[0].(map[string]any)
	etag := upload(t, put, tr.signed(p1["url"], host), p1["headers"], "hello")
	tr.ok("completeUpload", post, "/v1/u/"+multiToken+"/complete", fmt.Sprintf(`{"parts":[{"part_number":1,"etag":%q}]}`, etag), "Authorization", "")
	mp = tr.ok("createMultipart", post, v1+"multipart", `{"key":"dropped.bin","size":5}`)
	tr.ok("abortMultipart", http.MethodDelete, "/v1/u/"+tr.grant("upload token", mp["upload_token"]), "", "Authorization", "")

	in := tr.ok("mintUploadToken", post, v1+"upload-tokens", `{"prefix":"inbox/","bound_meta":"case-7"}`)
	inToken := tr.grant("intake token", in["token"])
	tr.ok("intakeUpload", post, "/v1/u/"+inToken, "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"p.txt\"\r\n\r\nhello\r\n--b--\r\n",
		"Authorization", "", "Content-Type", "multipart/form-data; boundary=b")
	dl := tr.ok("mintDownloadUrl", post, v1+"download-urls", `{"key":"a.txt"}`)
	downURL := tr.grant("download URL", dl["url"])
	tr.ok("getSignedDownload", get, downURL, "", "Authorization", "")
	tr.ok("getPublicObject", get, "/p/files/pub.txt", "", "Authorization", "")
	tr.ok("getHealth", get, "/health", "")
	tr.ok("getReady", get, "/ready", "")
	tr.ok("getVersion", get, "/version", "")

	// Secrets where they do not belong, and tokens that fail.
	for _, target := range []string{
		obj + apiKey, obj + "a.txt?key=" + apiKey, "/v1/stores/" + secret + "/objects/a", "/v1/" + apiKey, "/" + directToken, "/p/files/" + apiKey, "/p/" + inToken + "/x",
		v1 + "objects?cursor=" + apiKey, v1 + "objects?prefix=" + inToken + "/", downURL + "x", downURL[:len(downURL)-4] + "AAAA", "/v1/d/" + inToken,
	} {
		tr.send("misplaced", get, target, nil)
	}
	for _, target := range []string{"/v1/u/" + inToken + "x", "/v1/u/" + directToken + "/parts", "/v1/u/" + directToken, "/v1/u/" + strings.TrimPrefix(downURL, "/v1/d/") + "/complete"} {
		tr.send("bad token", post, target, []byte(`{"part_numbers":[1]}`), "Authorization", "")
	}
	for _, a := range []string{"Bearer " + apiKey + "a", "Basic " + b64(apiKey), apiKey, "Bearer " + inToken, "Bearer rmb_" + strings.Repeat("a", 12) + "_" + secret} {
		tr.send("bad credential", get, obj+"a.txt", nil, "Authorization", a)
	}
	tr.send("bad body", post, v1+"copy", []byte(`{"source_key":"`+apiKey+`","`+canarySecret+`":1}`))
	tr.send("bad header", put, obj+"x", []byte("x"), "Rumbufs-Visibility", apiKey)
	tr.send("bad method", apiKey[:20], obj+"x", nil)

	// The failing store.
	const bad = "/v1/stores/down/"
	for _, c := range [][3]string{
		{get, "objects/a", ""}, {http.MethodHead, "objects/a", ""}, {put, "objects/a", "x"}, {http.MethodDelete, "objects/a", ""}, {get, "objects", ""},
		{post, "copy", `{"source_key":"a","destination_key":"b"}`}, {post, "batch-delete", `{"keys":["a","b"]}`}, {get, "access/a", ""},
		{post, "presign/put", `{"key":"a","visibility":"public"}`}, {post, "presign/get", `{"key":"a"}`}, {post, "multipart", `{"key":"a","size":5}`}, {post, "download-urls", `{"key":"a"}`},
	} {
		if status, b := tr.send("failing store", c[0], bad+c[1], []byte(c[2])); status < 500 && c[1] != "batch-delete" {
			t.Errorf("failing store: %s %s = %d %s", c[0], c[1], status, b)
		}
	}
	tr.send("failing store", get, "/p/down/a", nil)
	tr.ok("getMetrics", get, "/metrics", "")

	// Every operation was driven.
	spec, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ids := regexp.MustCompile(`operationId: (\w+)`).FindAllStringSubmatch(string(spec), -1)
	for _, id := range ids {
		if !tr.ops[id[1]] {
			t.Errorf("%s was not driven", id[1])
		}
	}
	if len(ids) != 27 || len(tr.ops) != 27 {
		t.Errorf("%d operations in the contract, %d driven", len(ids), len(tr.ops))
	}

	n.cancel()
	if code := n.wait(t); code != 0 {
		t.Errorf("exit %d", code)
	}
	for what, marker := range tr.markers {
		for name, text := range map[string]string{"stdout": n.out.String(), "stderr": n.errOut.String()} {
			if i := strings.Index(text, marker); i >= 0 {
				line := text[strings.LastIndex(text[:i], "\n")+1:]
				t.Errorf("%s in %s: %.300s", what, name, line)
			}
		}
		for _, a := range tr.answers {
			if slices.Contains(a.grants, what) {
				continue
			}
			if bytes.Contains(a.body, []byte(marker)) || strings.Contains(fmt.Sprint(a.header), marker) {
				t.Errorf("%s in the answer to %s: %v %.300s", what, a.what, a.header, a.body)
			}
		}
	}

	// Every request to the store went to the configured address.
	wire.mu.Lock()
	defer wire.mu.Unlock()
	if len(wire.hosts) != 1 || wire.hosts[host] == 0 {
		t.Errorf("the store saw the hosts %v, want only %s", wire.hosts, host)
	}
	for _, op := range []string{"HeadBucket", "ListObjectsV2", "HeadObject", "GetObject", "PutObject", "DeleteObject", "CopyObject", "CreateMultipartUpload", "UploadPart", "ListParts", "AbortMultipartUpload", "CompleteMultipartUpload"} {
		if wire.ops[op] == 0 {
			t.Errorf("the store never saw %s", op)
		}
	}
	if !strings.Contains(strings.Join(wire.auth, " "), canaryAKID) {
		t.Error("the requests were not signed with the canary key")
	}
}

// TestCanaryStartup: a configuration that refuses to start says what is wrong
// and shows no secret, also when the secret is in the wrong place.
func TestCanaryStartup(t *testing.T) {
	apiKey, stored, err := auth.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	file := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const p = "RUMBUFS_STORES__FILES__"
	base := map[string]string{
		"RUMBUFS_SERVER__ADDR": "127.0.0.1:0", "RUMBUFS_LOG_HMAC_KEY": b64(canaryLog), "RUMBUFS_SIGNING_KEYS": "k1:" + b64(canarySigning), "RUMBUFS_CURSOR_KEY": "k1:" + b64(canaryCursor),
		"RUMBUFS_API_KEYS__TEST__HASH": stored, "RUMBUFS_API_KEYS__TEST__PREFIXES": "*", "RUMBUFS_API_KEYS__TEST__SCOPES": "objects:read",
		p + "PRESET": "aws", p + "BUCKET": "bkt", p + "REGION": "eu-west-1", p + "ACCESS_KEY_ID": canaryAKID, p + "SECRET_ACCESS_KEY": canarySecret,
	}
	cases := []struct {
		name string
		set  map[string]string
		args []string
	}{
		{"password in the endpoint", map[string]string{p + "ENDPOINT": "https://user:" + canarySecret + "@store.example"}, nil},
		{"secret as endpoint", map[string]string{p + "ENDPOINT": canarySecret}, nil},
		{"plain-HTTP endpoint with a password", map[string]string{p + "ENDPOINT": "http://user:" + canarySecret + "@store.example"}, nil},
		{"signing key without an ID", map[string]string{"RUMBUFS_SIGNING_KEYS": b64(canarySigning)}, nil},
		{"signing key not encoded", map[string]string{"RUMBUFS_SIGNING_KEYS": "k1:" + canarySigning}, nil},
		{"signing key too short", map[string]string{"RUMBUFS_SIGNING_KEYS": "k1:" + b64(canarySecret[:20])}, nil},
		{"signing key as ID", map[string]string{"RUMBUFS_SIGNING_KEYS": canarySigning + canarySigning + ":" + b64(canarySigning)}, nil},
		{"repeated key ID", map[string]string{"RUMBUFS_CURSOR_KEY": "k1:" + b64(canaryCursor) + ",k1:" + b64(canarySigning)}, nil},
		{"log key not encoded", map[string]string{"RUMBUFS_LOG_HMAC_KEY": canaryLog}, nil},
		{"API key in place of its hash", map[string]string{"RUMBUFS_API_KEYS__TEST__HASH": apiKey}, nil},
		{"API key as a scope", map[string]string{"RUMBUFS_API_KEYS__TEST__SCOPES": apiKey}, nil},
		{"misspelled secret", map[string]string{p + "SECRET_KEY": canarySecret}, nil},
		{"secret in a variable's name", map[string]string{"RUMBUFS_" + strings.ToUpper(strings.ReplaceAll(canarySecret, "-", "_")): "x"}, nil},
		{"secret given twice", map[string]string{p + "SECRET_ACCESS_KEY_FILE": file("secret", canarySecret)}, nil},
		{"missing secret file", map[string]string{p + "SECRET_ACCESS_KEY": "", p + "SECRET_ACCESS_KEY_FILE": filepath.Join(dir, "none")}, nil},
		{"secret in place of its file", map[string]string{p + "SECRET_ACCESS_KEY": "", p + "SECRET_ACCESS_KEY_FILE": canarySecret}, nil},
		{"signing key in place of its file", map[string]string{"RUMBUFS_SIGNING_KEYS": "", "RUMBUFS_SIGNING_KEYS_FILE": "k1:" + b64(canarySigning)}, nil},
		{"signing key as an address", map[string]string{"RUMBUFS_SERVER__ADDR": "k1:" + b64(canarySigning)}, nil},
		{"secret as the config file", map[string]string{"RUMBUFS_CONFIG": canarySecret}, nil},
		{"secret as a boolean", map[string]string{"RUMBUFS_DEV": canarySecret}, nil},
		{"secret as an address", map[string]string{"RUMBUFS_SERVER__ADDR": canarySecret}, nil},
		{"secret as a preset", map[string]string{p + "PRESET": canarySecret}, nil},
		{"secret as a duration", map[string]string{"RUMBUFS_SERVER__DRAIN_DELAY": canarySecret}, nil},
		{"unknown field in the file", nil, []string{"serve", "--config", file("a.yaml", "stores:\n  files:\n    secret: "+canarySecret+"\n")}},
		{"broken file", nil, []string{"serve", "--config", file("b.yaml", "stores: [\n  secret_access_key: "+canarySecret+": x\n")}},
		{"secret in the file as a list", nil, []string{"serve", "--config", file("c.yaml", "stores:\n  files:\n    secret_access_key: ["+canarySecret+"]\n")}},
		{"probe of an unknown store", nil, []string{"probe", canarySecret}},
		{"policy of an unknown store", nil, []string{"policy", "explain", canarySecret, "a"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var env []string
			for k, v := range base {
				if w, ok := c.set[k]; ok {
					v = w
				}
				if v != "" {
					env = append(env, k+"="+v)
				}
			}
			for k, v := range c.set {
				if _, ok := base[k]; !ok {
					env = append(env, k+"="+v)
				}
			}
			args := c.args
			if args == nil {
				args = []string{"serve"}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var out, errOut syncBuf
			hooks := serveHooks{listening: func(string) { t.Error("the server started"); cancel() }}
			if code := dispatch(ctx, args, env, &out, &errOut, hooks); code == 0 {
				t.Errorf("exit 0")
			}
			said := out.String() + errOut.String()
			if strings.TrimSpace(said) == "" {
				t.Error("no reason given")
			}
			for _, s := range []string{canaryAKID, canarySecret, canarySecret[:20], b64(canarySecret[:20]), canarySigning, b64(canarySigning), canaryCursor, b64(canaryCursor), canaryLog, b64(canaryLog), strings.Split(apiKey, "_")[2], strings.Split(stored, ":")[2]} {
				if strings.Contains(strings.ToLower(said), strings.ToLower(s)) {
					t.Errorf("a secret is shown: %s", said)
				}
			}
		})
	}
}
