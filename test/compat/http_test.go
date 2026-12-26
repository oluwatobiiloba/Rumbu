//go:build compat

package compat

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
)

// server is the rumbufs binary started once for all HTTP cases, with one store
// per target.
type server struct {
	base       string // http://127.0.0.1:<port>
	fullKey    string // API key for every store
	limitedKey string // API key for the first store only
	firstStore string
	cmd        *exec.Cmd
	done       chan struct{}
	logKey     []byte   // the server's log HMAC key, to compute the hash a key gets in the logs
	stdout     *capture // everything the server wrote to stdout
	stderr     *capture // everything the server wrote to stderr
}

// capture keeps what the child writes, so a case can look for a string in it.
// It is never printed: against a real provider it can hold endpoints. A case
// reports only whether a string was found, and in which stream.
type capture struct {
	mu  sync.Mutex
	buf bytes.Buffer
	tee io.Writer // RUMBUFS_COMPAT_SERVER_LOG, when set
}

func (c *capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(p)
	c.mu.Unlock()
	if c.tee != nil {
		_, _ = c.tee.Write(p)
	}
	return len(p), nil
}

// contains reports whether s is anywhere in the captured output.
func (c *capture) contains(s string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Contains(c.buf.Bytes(), []byte(s))
}

// jsonLines returns every captured line that is a JSON object.
func (c *capture) jsonLines() []map[string]any {
	c.mu.Lock()
	data := bytes.Clone(c.buf.Bytes())
	c.mu.Unlock()
	var out []map[string]any
	for _, line := range bytes.Split(data, []byte("\n")) {
		var m map[string]any
		if json.Unmarshal(line, &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

// logRef is the hash the server's logs and audit lines show for a key.
func (s *server) logRef(store, rawKey string) string {
	m := hmac.New(sha256.New, s.logKey)
	m.Write([]byte(store + ":" + rawKey))
	return "hmac:" + hex.EncodeToString(m.Sum(nil))[:32]
}

// waitFor polls cond for up to 10 seconds: the child's output reaches the
// capture a moment after it is written.
func waitFor(cond func() bool) bool {
	deadline := time.Now().Add(10 * time.Second)
	for {
		if cond() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

var (
	srvOnce sync.Once
	srvVal  *server
	srvErr  error
)

func httpServer(t *testing.T) *server {
	t.Helper()
	srvOnce.Do(func() { srvVal, srvErr = startServer(t) })
	if srvErr != nil {
		t.Fatalf("the rumbufs binary did not start: %v", srvErr)
	}
	return srvVal
}

// stopServer stops the binary started by httpServer, if any.
func stopServer() {
	s := srvVal
	if s == nil || s.cmd == nil || s.cmd.Process == nil {
		return
	}
	_ = s.cmd.Process.Signal(os.Interrupt)
	select {
	case <-s.done:
	case <-time.After(30 * time.Second):
		_ = s.cmd.Process.Kill()
		<-s.done
	}
}

func randB64(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return base64.StdEncoding.EncodeToString(b)
}

// startServer writes the config, starts the binary on a free port and waits
// for /ready. The config holds only ${VAR} references; the values reach the
// child through an environment with every RUMBUFS_* variable dropped (the
// config refuses unknown ones), the needed values renamed without the prefix.
func startServer(t *testing.T) (*server, error) {
	t.Helper()
	if buildErr != nil {
		return nil, fmt.Errorf("build: %w", buildErr)
	}
	targets := targetList(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	fullKey, fullHash, err := auth.Generate(rand.Reader)
	if err != nil {
		return nil, err
	}
	limKey, limHash, err := auth.Generate(rand.Reader)
	if err != nil {
		return nil, err
	}

	var childEnv []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "RUMBUFS_") {
			childEnv = append(childEnv, kv)
		}
	}
	add := func(name, value string) { childEnv = append(childEnv, name+"="+value) }
	logKeyB64 := randB64(32)
	logKey, err := base64.StdEncoding.DecodeString(logKeyB64)
	if err != nil {
		return nil, err
	}
	add("COMPAT_LOG_HMAC_KEY", logKeyB64)
	add("COMPAT_SIGNING_KEYS", "k1:"+randB64(32))
	add("COMPAT_CURSOR_KEY", "k1:"+randB64(32))
	add("COMPAT_FULL_HASH", fullHash)
	add("COMPAT_LIMITED_HASH", limHash)

	var y strings.Builder
	plainHTTP := false
	for _, target := range targets {
		if strings.HasPrefix(env(t, target, "ENDPOINT"), "http://") {
			plainHTTP = true
		}
	}
	if plainHTTP {
		y.WriteString("dev: true\n")
	}
	fmt.Fprintf(&y, "server:\n  addr: %s\n", addr)
	y.WriteString("log_hmac_key: ${COMPAT_LOG_HMAC_KEY}\nsigning_keys: ${COMPAT_SIGNING_KEYS}\ncursor_key: ${COMPAT_CURSOR_KEY}\n")
	// The public route's rate limit is lifted for the run, and its negative cache
	// is off, so every public request reaches the store (PUB-TIMING, HTTP-PUB-404).
	y.WriteString("public:\n  rate_limit:\n    per_second: 1000\n    burst: 1000\n  negative_cache:\n    ttl: 0s\nstores:\n")
	for _, target := range targets {
		up := strings.ToUpper(target)
		for _, f := range []string{"ENDPOINT", "REGION", "BUCKET", "ACCESS_KEY", "SECRET_KEY"} {
			add("COMPAT_"+up+"_"+f, env(t, target, f))
		}
		fmt.Fprintf(&y, "  %s:\n    preset: %s\n    endpoint: ${COMPAT_%s_ENDPOINT}\n    region: ${COMPAT_%s_REGION}\n    bucket: ${COMPAT_%s_BUCKET}\n    path_style: true\n    sweep_multipart: false\n    allow_reusable_upload_urls: true\n    access_key_id: ${COMPAT_%s_ACCESS_KEY}\n    secret_access_key: ${COMPAT_%s_SECRET_KEY}\n",
			target, target, up, up, up, up, up)
		if v := os.Getenv("RUMBUFS_COMPAT_CHECKSUMS"); v != "" {
			fmt.Fprintf(&y, "    checksums: %s\n", v)
		}
		// Rules are YAML only, and only for keys under this run's prefix. Every
		// other case writes its keys outside these two subtrees, so they run with
		// no rule at all.
		y.WriteString("    rules:\n")
		for _, pattern := range ruleMatches(testKey(t, "")) {
			fmt.Fprintf(&y, "      - match: %q\n        classification: pii\n", pattern)
		}
	}
	y.WriteString("api_keys:\n  full:\n    hash: ${COMPAT_FULL_HASH}\n    scopes: [objects:read, objects:write, objects:delete, access:write]\n    prefixes: \"*\"\n    stores: \"*\"\n")
	fmt.Fprintf(&y, "  limited:\n    hash: ${COMPAT_LIMITED_HASH}\n    scopes: [objects:read, objects:write, objects:delete]\n    prefixes: \"*\"\n    stores: [%s]\n", targets[0])

	cfg := filepath.Join(t.TempDir(), "rumbufs.yaml")
	if err := os.WriteFile(cfg, []byte(y.String()), 0o600); err != nil {
		return nil, err
	}

	cmd := exec.Command(rumbufsBin, "serve", "--config", cfg) //nolint:gosec // the binary this run just built.
	cmd.Env = childEnv
	// The output is kept in memory for the cases, and also written to the file
	// RUMBUFS_COMPAT_SERVER_LOG names, when it is set.
	stdout, stderr := &capture{}, &capture{}
	if path := os.Getenv("RUMBUFS_COMPAT_SERVER_LOG"); path != "" {
		if f, err := os.Create(path); err == nil { //nolint:gosec // a path the operator chose.
			stdout.tee, stderr.tee = f, f
		}
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start: %w", err)
	}
	s := &server{base: "http://" + addr, fullKey: fullKey, limitedKey: limKey, firstStore: targets[0], cmd: cmd, done: make(chan struct{}), logKey: logKey, stdout: stdout, stderr: stderr}
	go func() { _ = cmd.Wait(); close(s.done) }()

	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-s.done:
			return nil, fmt.Errorf("the binary exited (%v) before it was ready; set RUMBUFS_COMPAT_SERVER_LOG to see why", cmd.ProcessState)
		default:
		}
		if resp, err := http.Get(s.base + "/ready"); err == nil {
			var st struct {
				Degraded []string `json:"degraded"`
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && json.Unmarshal(body, &st) == nil && len(st.Degraded) == 0 {
				return s, nil
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	stopServer()
	return nil, fmt.Errorf("not ready within 90s; set RUMBUFS_COMPAT_SERVER_LOG to see why")
}

// httpEnv is what an HTTP case works with.
type httpEnv struct {
	target string
	srv    *server
	sdk    *s3.Client
	bucket string
}

var httpClient = &http.Client{
	Timeout:       3 * time.Minute,
	Transport:     freshConns(),
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// freshConns does not keep a connection that a store may be about to close. AWS
// closes one after about 6 idle seconds (measured 2026-12-26), and net/http does
// not repeat a PUT that was sent on it. RumbuFS is not affected: the SDK repeats
// its requests, because their bodies are in memory.
func freshConns() *http.Transport {
	tr, _ := http.DefaultTransport.(*http.Transport)
	tr = tr.Clone()
	tr.IdleConnTimeout = 2 * time.Second
	return tr
}

// netReason says why a request got no answer. It leaves out the text of the
// error, which can hold the URL or the store's address.
func netReason(err error) string {
	var errno syscall.Errno
	var ne net.Error
	switch {
	case errors.As(err, &errno):
		return errno.Error()
	case errors.Is(err, net.ErrClosed), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "the connection was closed"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return fmt.Sprintf("%T", err)
}

type apiResp struct {
	status int
	header http.Header
	body   []byte
}

// call sends one request as apiKey and validates the response against the
// OpenAPI contract. target is the escaped path and query.
func (e *httpEnv) callAs(t *testing.T, apiKey, method, target string, hdr map[string]string, body []byte) apiResp {
	t.Helper()
	req, err := http.NewRequest(method, e.srv.base+target, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("%s: transport error", method)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s: reading the response: %v", method, err)
	}
	checkContract(t, method, req.URL.Path, resp, data)
	return apiResp{resp.StatusCode, resp.Header, data}
}

func (e *httpEnv) call(t *testing.T, method, target string, hdr map[string]string, body []byte) apiResp {
	t.Helper()
	return e.callAs(t, e.srv.fullKey, method, target, hdr, body)
}

func (e *httpEnv) objects() string { return "/v1/stores/" + e.target + "/objects" }
func (e *httpEnv) objectPath(k string) string {
	return e.objects() + "/" + url.PathEscape(k)
}

func (e *httpEnv) want(t *testing.T, what string, r apiResp, status int) {
	t.Helper()
	if r.status != status {
		t.Fatalf("%s: status %d, want %d", what, r.status, status)
	}
}

func decode[T any](t *testing.T, r apiResp) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(r.body, &v); err != nil {
		t.Fatalf("response is not the expected JSON: %v", err)
	}
	return v
}

type objectInfo struct {
	Key      string `json:"key"`
	Size     int64  `json:"size"`
	ObjectID string `json:"object_id"`
}

// put stores body under k with PUT and returns the ObjectInfo.
func (e *httpEnv) put(t *testing.T, k, contentType, body string) objectInfo {
	t.Helper()
	sweep(t, e.target, k)
	r := e.call(t, http.MethodPut, e.objectPath(k), map[string]string{"Content-Type": contentType}, []byte(body))
	e.want(t, "PUT", r, http.StatusCreated)
	return decode[objectInfo](t, r)
}

func (e *httpEnv) getBody(t *testing.T, k string) apiResp {
	t.Helper()
	r := e.call(t, http.MethodGet, e.objectPath(k), nil, nil)
	e.want(t, "GET", r, http.StatusOK)
	return r
}

func (e *httpEnv) jsonBody(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var jsonHdr = map[string]string{"Content-Type": "application/json"}

func TestHTTP(t *testing.T) {
	cases := []struct {
		id, capability string
		fn             func(*testing.T, *httpEnv)
	}{
		{"HTTP-LIST", "list_continuation", httpList},
		{"HTTP-COPY", "server_side_copy", httpCopy},
		{"HTTP-MOVE", "server_side_copy", httpMove},
		{"HTTP-BATCH", "", httpBatch},
		{"HTTP-PATCH", "copy_replace_metadata", httpPatch},
		{"HTTP-FORM", "", httpForm},
		{"HTTP-SCOPE", "", httpScope},
		{"HTTP-NAMES", "server_side_copy", httpNames},
		{"HTTP-PUB-404", "", httpPub404},
		{"HTTP-PUB-SERVE", "", httpPubServe},
		{"HTTP-PUB-PII", "copy_replace_metadata", httpPubPII},
		{"HTTP-PUB-COPY", "server_side_copy", httpPubCopy},
		{"HTTP-ZERO-1", "", httpZero1},
		{"HTTP-FLIP-KEEP", "copy_replace_metadata", httpFlipKeep},
		{"HTTP-LIST-ACCESS", "list_continuation", httpListAccess},
		{"HTTP-CANARY", "", httpCanary},
		{"HTTP-SIGNED-GET", "", httpSignedGet},
		{"HTTP-INTAKE", "", httpIntake},
		{"HTTP-DISCONNECT", "", httpDisconnect},
		{"HTTP-DIRECT", "presign", httpDirect},
		{"HTTP-MULTIPART", "presign", httpMultipart},
		{"PUB-TIMING", "", pubTiming},
	}
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			for _, c := range cases {
				t.Run(c.id, func(t *testing.T) {
					rec(t, target, c.id, c.capability)
					if c.capability != "" {
						needs(t, target, c.capability)
					}
					e := &httpEnv{target: target, srv: httpServer(t), sdk: sdkClient(t, target), bucket: env(t, target, "BUCKET")}
					c.fn(t, e)
				})
			}
		})
	}
}

// httpList: 12 creates, then a walk at limit 5 gives each key once.
func httpList(t *testing.T, e *httpEnv) {
	prefix := testKey(t, "http-list-"+newUUID(t)+"/")
	created := map[string]bool{}
	for i := range 12 {
		r := e.call(t, http.MethodPost, e.objects()+"?prefix="+url.QueryEscape(prefix),
			map[string]string{"Content-Type": "text/plain"}, fmt.Appendf(nil, "item-%d", i))
		e.want(t, "create", r, http.StatusCreated)
		info := decode[objectInfo](t, r)
		if !strings.HasPrefix(info.Key, prefix) {
			t.Fatalf("generated key is outside the prefix")
		}
		sweep(t, e.target, info.Key)
		created[info.Key] = true
	}
	got := map[string]int{}
	cursor := ""
	pages := 0
	for range 50 {
		target := e.objects() + "?limit=5&prefix=" + url.QueryEscape(prefix)
		if cursor != "" {
			target += "&cursor=" + url.QueryEscape(cursor)
		}
		r := e.call(t, http.MethodGet, target, nil, nil)
		e.want(t, "list", r, http.StatusOK)
		page := decode[struct {
			Entries []struct {
				Kind string `json:"kind"`
				Key  string `json:"key"`
			} `json:"entries"`
			NextCursor string `json:"next_cursor"`
		}](t, r)
		pages++
		if len(page.Entries) > 5 {
			t.Errorf("a page of %d entries at limit 5", len(page.Entries))
		}
		for _, en := range page.Entries {
			got[en.Key]++
		}
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	if cursor != "" {
		t.Fatalf("the walk did not end")
	}
	if pages < 3 {
		t.Errorf("12 keys at limit 5 came in %d pages", pages)
	}
	if len(got) != len(created) {
		t.Errorf("walk found %d keys, want %d", len(got), len(created))
	}
	for k := range created {
		if got[k] != 1 {
			t.Errorf("a created key was listed %d times", got[k])
		}
	}
}

func httpCopy(t *testing.T, e *httpEnv) {
	base := testKey(t, "http-copy-"+newUUID(t)+"/")
	src, dst := base+"src", base+"dst"
	sweep(t, e.target, dst)
	srcInfo := e.put(t, src, "text/plain", "copy me")
	r := e.call(t, http.MethodPost, "/v1/stores/"+e.target+"/copy", jsonHdr, e.jsonBody(t, map[string]string{"source_key": src, "destination_key": dst}))
	e.want(t, "copy", r, http.StatusCreated)
	if got := decode[objectInfo](t, r); got.Key != dst || got.Size != 7 {
		t.Errorf("copy result: key match %v, size %d", got.Key == dst, got.Size)
	} else if got.ObjectID == "" || got.ObjectID == srcInfo.ObjectID {
		t.Errorf("the copy did not get a new object id")
	}
	g := e.getBody(t, dst)
	if string(g.body) != "copy me" || g.header.Get("Content-Type") != "text/plain" {
		t.Errorf("copy body or content type differs")
	}
	e.getBody(t, src)
}

func httpMove(t *testing.T, e *httpEnv) {
	base := testKey(t, "http-move-"+newUUID(t)+"/")
	src, dst := base+"src", base+"dst"
	sweep(t, e.target, dst)
	srcInfo := e.put(t, src, "text/plain", "move me")
	r := e.call(t, http.MethodPost, "/v1/stores/"+e.target+"/move", jsonHdr, e.jsonBody(t, map[string]string{"source_key": src, "destination_key": dst}))
	e.want(t, "move", r, http.StatusOK)
	if got := decode[objectInfo](t, r); got.Key != dst || got.ObjectID != srcInfo.ObjectID {
		t.Errorf("move result: key match %v, kept object id %v", got.Key == dst, got.ObjectID == srcInfo.ObjectID)
	}
	if g := e.getBody(t, dst); string(g.body) != "move me" {
		t.Errorf("moved body differs")
	}
	e.want(t, "GET of the moved source", e.call(t, http.MethodGet, e.objectPath(src), nil, nil), http.StatusNotFound)
}

func httpBatch(t *testing.T, e *httpEnv) {
	base := testKey(t, "http-batch-"+newUUID(t)+"/")
	keys := []string{base + "a", base + "b", base + "c"}
	for _, k := range keys {
		e.put(t, k, "text/plain", "x")
	}
	r := e.call(t, http.MethodPost, "/v1/stores/"+e.target+"/batch-delete", jsonHdr,
		e.jsonBody(t, map[string][]string{"keys": append(slices.Clone(keys), base+"never-existed")}))
	e.want(t, "batch-delete", r, http.StatusOK)
	res := decode[struct {
		Deleted []string `json:"deleted"`
		Errors  []struct {
			Key  string `json:"key"`
			Code string `json:"code"`
		} `json:"errors"`
	}](t, r)
	if len(res.Errors) != 0 {
		t.Errorf("batch-delete reported %d errors", len(res.Errors))
	}
	for _, k := range keys {
		if !slices.Contains(res.Deleted, k) {
			t.Errorf("a deleted key is not in the result")
		}
		if _, err := e.sdk.HeadObject(opCtx(t), &s3.HeadObjectInput{Bucket: aws.String(e.bucket), Key: aws.String(k)}); err == nil || !isNotFound(err) {
			t.Errorf("a batch-deleted object is still there")
		}
	}
}

func httpPatch(t *testing.T, e *httpEnv) {
	k := testKey(t, "http-patch-"+newUUID(t))
	e.put(t, k, "text/plain", "patch me")
	r := e.call(t, http.MethodPatch, e.objectPath(k), jsonHdr,
		e.jsonBody(t, map[string]string{"cache_control": "max-age=60", "content_language": "en"}))
	e.want(t, "patch", r, http.StatusOK)
	head, err := e.sdk.HeadObject(opCtx(t), &s3.HeadObjectInput{Bucket: aws.String(e.bucket), Key: aws.String(k)})
	if err != nil {
		t.Fatalf("HEAD: %s", errKind(err))
	}
	if aws.ToString(head.CacheControl) != "max-age=60" || aws.ToString(head.ContentLanguage) != "en" {
		t.Errorf("the store does not hold the patched headers")
	}
	if aws.ToString(head.ContentType) != "text/plain" {
		t.Errorf("the content type changed")
	}
}

// httpForm: a 9 MiB form upload (the streamed multipart path) with
// classification none keeps the filename, which GET serves as filename*.
func httpForm(t *testing.T, e *httpEnv) {
	const size = 9 << 20
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.WriteField("classification", "none"); err != nil {
		t.Fatal(err)
	}
	part, err := w.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="file"; filename="résumé.bin"`},
		"Content-Type":        {"application/octet-stream"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(payload)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	prefix := testKey(t, "http-form-"+newUUID(t)+"/")
	r := e.call(t, http.MethodPost, e.objects()+"?prefix="+url.QueryEscape(prefix),
		map[string]string{"Content-Type": w.FormDataContentType()}, buf.Bytes())
	e.want(t, "form create", r, http.StatusCreated)
	info := decode[objectInfo](t, r)
	sweep(t, e.target, info.Key)
	if info.Size != size {
		t.Errorf("stored size %d, want %d", info.Size, size)
	}
	g := e.getBody(t, info.Key)
	if got := g.header.Get("Content-Disposition"); got != "attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.bin" {
		t.Errorf("Content-Disposition = %q", got)
	}
	if sha256.Sum256(g.body) != sha256.Sum256(payload) {
		t.Errorf("the form body differs after the round trip")
	}
}

// httpNames: no other spelling of a name reads, changes or publishes the file
// (ADR 0008). A store reads "a//b" as "a/b" or it does not; the preset says
// which, and this is where a wrong preset shows.
func httpNames(t *testing.T, e *httpEnv) {
	dir := testKey(t, "")
	name := "names-" + newUUID(t)
	k := dir + "pubrule/" + name // the rule makes it pii, which is never public under this name.
	e.put(t, k, "text/plain", "the file")
	caps, _ := backend.Preset(e.target)
	for what, s := range map[string]string{
		"a slash at the start": "/" + k,
		"a double slash":       dir + "pubrule//" + name,
		"a backslash":          dir + `pubrule\` + name,
		"both":                 dir + `pubrule/\` + name,
	} {
		apart := caps.KeepsApart(mustKey(t, s))
		check := func(op string, r apiResp) {
			t.Helper()
			if !apart {
				e.wantProblem(t, op+" with "+what, r, http.StatusBadRequest, "invalid_key")
			} else if r.status == http.StatusBadRequest {
				t.Errorf("%s with %s: refused, but the preset says the store keeps such names apart", op, what)
			}
		}
		get := e.call(t, http.MethodGet, e.objectPath(s), nil, nil)
		check("GET", get)
		if get.status == http.StatusOK {
			t.Errorf("GET with %s reads a file nobody stored", what)
		}
		check("PATCH access", e.patchAccess(t, s, map[string]string{"visibility": "public"}))
		check("DELETE", e.call(t, http.MethodDelete, e.objectPath(s), nil, nil))
		if !apart || !strings.HasPrefix(s, "/") { // stored, a name with a slash at the start would leave the run's prefix.
			sweep(t, e.target, s)
			check("PUT", e.call(t, http.MethodPut, e.objectPath(s), map[string]string{"Content-Type": "text/plain", "Rumbufs-Visibility": "public", "Rumbufs-Classification": "none"}, []byte("another file")))
		}
		if r := e.getBody(t, k); string(r.body) != "the file" {
			t.Fatalf("%s changed the file", what)
		}
		if r := e.pub(t, k, nil); r.status != http.StatusNotFound {
			t.Fatalf("%s published the file", what)
		}
		if r := e.pub(t, s, nil); string(r.body) == "the file" {
			t.Fatalf("the public route serves the file with %s", what)
		}
	}
}

// httpScope: the limited key writes to the first store and gets 404 on every
// other store, where nothing is stored.
func httpScope(t *testing.T, e *httpEnv) {
	k := testKey(t, "http-scope-"+newUUID(t))
	sweep(t, e.target, k)
	want, name := http.StatusNotFound, "out of scope"
	if e.target == e.srv.firstStore {
		want, name = http.StatusCreated, "in scope"
	}
	r := e.callAs(t, e.srv.limitedKey, http.MethodPut, e.objectPath(k), map[string]string{"Content-Type": "text/plain"}, []byte("scope"))
	if r.status != want {
		t.Errorf("limited key on a store %s: status %d, want %d", name, r.status, want)
	}
	if want == http.StatusNotFound {
		if _, err := e.sdk.HeadObject(opCtx(t), &s3.HeadObjectInput{Bucket: aws.String(e.bucket), Key: aws.String(k)}); err == nil {
			t.Errorf("the refused write stored an object")
		}
	}
}
