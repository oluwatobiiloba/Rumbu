package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbu/internal/config"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/obs"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// lines returns the stdout lines decoded as JSON objects.
func (s *syncBuf) lines(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	sc := bufio.NewScanner(strings.NewReader(s.String()))
	for sc.Scan() {
		m := map[string]any{}
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("stdout line is not JSON: %q", sc.Text())
		}
		out = append(out, m)
	}
	return out
}

type node struct {
	addr   string
	apiKey string
	fake   *memfake.Fake
	out    *syncBuf
	errOut *syncBuf
	cancel context.CancelFunc
	done   chan int
}

func (n *node) url(p string) string { return "http://" + n.addr + p }

func (n *node) req(t *testing.T, method, path string, body io.Reader) *http.Response {
	t.Helper()
	r, err := http.NewRequest(method, n.url(path), body)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+n.apiKey)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (n *node) status(t *testing.T, path string) int {
	t.Helper()
	resp, err := http.Get(n.url(path))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func startNode(t *testing.T, extra ...string) *node {
	t.Helper()
	return startNodeOn(t, memfake.New(), extra...)
}

func startNodeOn(t *testing.T, fake *memfake.Fake, extra ...string) *node {
	t.Helper()
	apiKey, stored, err := auth.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env := append([]string{
		"RUMBUFS_DEV=true",
		"RUMBUFS_SERVER__ADDR=127.0.0.1:0",
		"RUMBUFS_STORES__FILES__PRESET=garage",
		"RUMBUFS_STORES__FILES__BUCKET=bkt",
		"RUMBUFS_STORES__FILES__REGION=eu-west-1",
		"RUMBUFS_STORES__FILES__ACCESS_KEY_ID=AKIDEXAMPLEVALUE",
		"RUMBUFS_STORES__FILES__SECRET_ACCESS_KEY=SECRETEXAMPLEVALUE",
		"RUMBUFS_API_KEYS__TEST__HASH=" + stored,
		"RUMBUFS_API_KEYS__TEST__SCOPES=objects:read,objects:write,objects:delete",
		"RUMBUFS_API_KEYS__TEST__PREFIXES=*",
	}, extra...)
	n := &node{apiKey: apiKey, fake: fake, out: &syncBuf{}, errOut: &syncBuf{}, done: make(chan int, 1)}
	n.launch(t, env, func(string, config.Store) (backend.Backend, error) { return n.fake, nil })
	return n
}

// launch starts the server with env and waits until it is ready. A nil
// newBackend is the S3 driver, as in production.
func (n *node) launch(t *testing.T, env []string, newBackend func(string, config.Store) (backend.Backend, error), args ...string) {
	t.Helper()
	listening := make(chan string, 1)
	hooks := serveHooks{newBackend: newBackend, listening: func(a string) { listening <- a }}
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	t.Cleanup(cancel)
	go func() { n.done <- dispatch(ctx, append([]string{"serve"}, args...), env, n.out, n.errOut, hooks) }()
	select {
	case n.addr = <-listening:
	case code := <-n.done:
		t.Fatalf("serve exited %d: %s", code, n.errOut.String())
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not listen")
	}
	eventually(t, "/ready 200", func() bool { return n.status(t, "/ready") == 200 })
}

func (n *node) wait(t *testing.T) int {
	t.Helper()
	select {
	case code := <-n.done:
		return code
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not exit")
		return -1
	}
}

func TestServeConfigFlag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rumbufs.yaml")
	doc := `dev: true
server:
  addr: 127.0.0.1:0
stores:
  files:
    preset: garage
    bucket: bkt
    region: eu-west-1
    access_key_id: AKIDEXAMPLEVALUE
    secret_access_key: ${TEST_SECRET}
`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	n := &node{fake: memfake.New(), out: &syncBuf{}, errOut: &syncBuf{}, done: make(chan int, 1)}
	listening := make(chan string, 1)
	hooks := serveHooks{
		newBackend: func(_ string, c config.Store) (backend.Backend, error) {
			if string(c.SecretAccessKey.Bytes()) != "expanded" || c.Preset != "garage" {
				return nil, errors.New("store settings did not come from the file")
			}
			return n.fake, nil
		},
		listening: func(a string) { listening <- a },
	}
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	t.Cleanup(cancel)
	go func() {
		n.done <- dispatch(ctx, []string{"serve", "--config", path}, []string{"TEST_SECRET=expanded"}, n.out, n.errOut, hooks)
	}()
	select {
	case n.addr = <-listening:
	case code := <-n.done:
		t.Fatalf("serve exited %d: %s", code, n.errOut.String())
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not listen")
	}
	eventually(t, "/ready 200", func() bool { return n.status(t, "/ready") == 200 })
}

func TestServeRefusesBadConfig(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"serve"}, []string{"RUMBUFS_SERVER__ADDR=:8080", "RUMBUFS_BOGUS=1"}, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(errOut.String(), "RUMBUFS_BOGUS") {
		t.Fatalf("stderr %q does not name the variable", errOut.String())
	}
	if strings.Contains(out.String(), "config.load") {
		t.Fatalf("stdout has config.load: %q", out.String())
	}
	// No args means serve.
	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), nil, []string{"RUMBUFS_BOGUS=1"}, &out, &errOut); code != 1 {
		t.Fatalf("default command: exit %d", code)
	}
}

func TestServeEndToEnd(t *testing.T) {
	n := startNode(t)

	resp := n.req(t, http.MethodPut, "/v1/stores/files/objects/a/b.txt", strings.NewReader("hello"))
	_ = resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("PUT = %d", resp.StatusCode)
	}
	resp = n.req(t, http.MethodGet, "/v1/stores/files/objects/a/b.txt", nil)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello" {
		t.Fatalf("GET = %d %q", resp.StatusCode, body)
	}
	resp = n.req(t, http.MethodDelete, "/v1/stores/files/objects/a/b.txt", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("DELETE = %d", resp.StatusCode)
	}

	var firstEvent map[string]any
	var warnings []string
	for _, l := range n.out.lines(t) {
		if _, ok := l["event"]; ok && firstEvent == nil {
			firstEvent = l
		}
		if l["msg"] == "config warning" {
			warnings = append(warnings, l["warning"].(string))
		}
	}
	if firstEvent == nil || firstEvent["event"] != "config.load" {
		t.Fatalf("first audit line = %v", firstEvent)
	}
	actor, _ := firstEvent["actor"].(map[string]any)
	if actor["type"] != "system" || actor["id"] != "startup" {
		t.Fatalf("actor = %v", actor)
	}
	all := strings.Join(warnings, "|")
	if !strings.Contains(all, "RUMBUFS_DEV") || !strings.Contains(all, "RUMBUFS_LOG_HMAC_KEY") {
		t.Fatalf("warnings = %q", all)
	}
	for _, s := range []string{"SECRETEXAMPLEVALUE", "AKIDEXAMPLEVALUE", n.apiKey} {
		if strings.Contains(n.out.String(), s) || strings.Contains(n.errOut.String(), s) {
			t.Fatal("a secret reached the logs")
		}
	}

	n.cancel()
	if code := n.wait(t); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

// TestServeSignedDownload: a browser with no API key fetches a private file
// through a URL minted by the running server, under the configured cap, CORS
// origin and rate limit.
func TestServeSignedDownload(t *testing.T) {
	n := startNode(t, "RUMBUFS_TOKENS__TTL_CAP__PII=1m", "RUMBUFS_TOKENS__CORS_ORIGINS=https://app.example.com",
		"RUMBUFS_TOKENS__RATE_LIMIT__PER_SECOND=0.001", "RUMBUFS_TOKENS__RATE_LIMIT__BURST=2")
	resp := n.req(t, http.MethodPut, "/v1/stores/files/objects/a/b.txt", strings.NewReader("hello"))
	_ = resp.Body.Close()
	r, err := http.NewRequest(http.MethodPost, n.url("/v1/stores/files/download-urls"), strings.NewReader(`{"key":"a/b.txt","ttl_seconds":3600}`))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+n.apiKey)
	r.Header.Set("Content-Type", "application/json")
	if resp, err = http.DefaultClient.Do(r); err != nil {
		t.Fatal(err)
	}
	var out struct {
		URL       string    `json:"url"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	err = json.NewDecoder(resp.Body).Decode(&out)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("mint = %d (%v)", resp.StatusCode, err)
	}
	if left := time.Until(out.ExpiresAt); left > time.Minute || left < 30*time.Second {
		t.Errorf("lifetime = %v, want the configured 1m cap", left)
	}
	for _, want := range []int{200, 200, 429} {
		r, err := http.NewRequest(http.MethodGet, n.url(out.URL), nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", "https://app.example.com")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != want || (want == 200 && string(body) != "hello") {
			t.Errorf("redeem = %d %q, want %d", resp.StatusCode, body, want)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
			t.Errorf("Access-Control-Allow-Origin = %q", got)
		}
	}
	if strings.Contains(n.out.String(), strings.TrimPrefix(out.URL, "/v1/d/")) {
		t.Error("the token reached the logs")
	}
}

// slowPut starts a PUT whose body the test feeds through a pipe.
func slowPut(t *testing.T, n *node, key string) (pw *io.PipeWriter, result chan int) {
	t.Helper()
	pr, pw := io.Pipe()
	result = make(chan int, 1)
	go func() {
		r, err := http.NewRequest(http.MethodPut, n.url("/v1/stores/files/objects/"+key), pr)
		if err != nil {
			result <- -1
			return
		}
		r.Header.Set("Authorization", "Bearer "+n.apiKey)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			result <- -1
			return
		}
		_ = resp.Body.Close()
		result <- resp.StatusCode
	}()
	return pw, result
}

func TestServeDrainsOnCancel(t *testing.T) {
	n := startNode(t, "RUMBUFS_SERVER__DRAIN_DELAY=300ms")
	pw, result := slowPut(t, n, "slow.bin")
	if _, err := pw.Write([]byte("part one,")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	n.cancel()
	eventually(t, "/ready 503", func() bool { return n.status(t, "/ready") == 503 })
	select {
	case code := <-n.done:
		t.Fatalf("exited early with %d", code)
	default:
	}
	if _, err := pw.Write([]byte(" part two")); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	select {
	case st := <-result:
		if st != 201 {
			t.Fatalf("in-flight PUT = %d", st)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PUT did not finish")
	}
	if code := n.wait(t); code != 0 {
		t.Fatalf("exit %d", code)
	}
	data, _, ok := n.fake.Object("slow.bin")
	if !ok || string(data) != "part one, part two" {
		t.Fatalf("stored %q ok=%v", data, ok)
	}
}

func TestShutdownAbortsInFlightUpload(t *testing.T) {
	n := startNode(t, "RUMBUFS_SERVER__SHUTDOWN_TIMEOUT=100ms")
	pw, _ := slowPut(t, n, "stalled.bin")
	// More than one 8 MiB part, so the multipart upload is open, then stall.
	go func() { _, _ = pw.Write(make([]byte, 9<<20)) }()
	eventually(t, "open multipart upload", func() bool { return n.fake.OpenUploads() == 1 })

	// A slow abort: serve must wait for it, not exit while it is pending.
	release := n.fake.Block("AbortMultipart")
	time.AfterFunc(300*time.Millisecond, release)
	start := time.Now()
	n.cancel()
	code := n.wait(t)
	elapsed := time.Since(start)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	// Nothing may be left behind once serve has returned: no polling.
	if got := n.fake.OpenUploads(); got != 0 {
		t.Fatalf("OpenUploads = %d right after exit, want 0", got)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("shutdown took %v, want well inside ShutdownTimeout+closeWait", elapsed)
	}
	_ = pw.CloseWithError(io.ErrClosedPipe)
}

func TestServeShowsBackendCreateError(t *testing.T) {
	var out, errOut syncBuf
	env := []string{
		"RUMBUFS_DEV=true", "RUMBUFS_SERVER__ADDR=127.0.0.1:0",
		"RUMBUFS_STORES__FILES__PRESET=garage", "RUMBUFS_STORES__FILES__BUCKET=bkt", "RUMBUFS_STORES__FILES__REGION=eu-west-1",
		"RUMBUFS_STORES__FILES__ACCESS_KEY_ID=AKIDEXAMPLEVALUE", "RUMBUFS_STORES__FILES__SECRET_ACCESS_KEY=SECRETEXAMPLEVALUE",
	}
	hooks := serveHooks{newBackend: func(string, config.Store) (backend.Backend, error) {
		return nil, errors.New("s3: endpoint must be an http or https URL")
	}}
	code := dispatch(context.Background(), []string{"serve"}, env, &out, &errOut, hooks)
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	got := errOut.String()
	if !strings.Contains(got, "s3: endpoint must be an http or https URL") {
		t.Fatalf("driver error missing: %q", got)
	}
	for _, secret := range []string{"AKIDEXAMPLEVALUE", "SECRETEXAMPLEVALUE"} {
		if strings.Contains(got, secret) {
			t.Fatal("stderr leaks a credential")
		}
	}
}

func TestBackendResultThrottled(t *testing.T) {
	err := &backend.Error{Op: "Get", Kind: backend.ErrThrottled}
	if got := backendResult(err); got != "throttled" {
		t.Fatalf("backendResult = %q, want throttled", got)
	}
}

// closeRecorder is a backend whose Close is observable.
type closeRecorder struct {
	*memfake.Fake
	closed *atomic.Int32
}

func (c closeRecorder) Close() { c.closed.Add(1) }

func TestShutdownClosesDrivers(t *testing.T) {
	apiKey, stored, err := auth.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = apiKey
	env := []string{
		"RUMBUFS_DEV=true", "RUMBUFS_SERVER__ADDR=127.0.0.1:0",
		"RUMBUFS_STORES__FILES__PRESET=garage", "RUMBUFS_STORES__FILES__BUCKET=bkt", "RUMBUFS_STORES__FILES__REGION=eu-west-1",
		"RUMBUFS_STORES__FILES__ACCESS_KEY_ID=AKIDEXAMPLEVALUE", "RUMBUFS_STORES__FILES__SECRET_ACCESS_KEY=SECRETEXAMPLEVALUE",
		"RUMBUFS_API_KEYS__TEST__HASH=" + stored, "RUMBUFS_API_KEYS__TEST__SCOPES=objects:read", "RUMBUFS_API_KEYS__TEST__PREFIXES=*",
	}
	var closed atomic.Int32
	listening := make(chan string, 1)
	hooks := serveHooks{
		newBackend: func(string, config.Store) (backend.Backend, error) {
			return closeRecorder{Fake: memfake.New(), closed: &closed}, nil
		},
		listening: func(a string) { listening <- a },
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan int, 1)
	var out, errOut syncBuf
	go func() { done <- dispatch(ctx, []string{"serve"}, env, &out, &errOut, hooks) }()
	select {
	case <-listening:
	case code := <-done:
		t.Fatalf("serve exited %d: %s", code, errOut.String())
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not listen")
	}
	if closed.Load() != 0 {
		t.Fatal("driver closed before shutdown")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not exit")
	}
	if got := closed.Load(); got != 1 {
		t.Fatalf("Close called %d times, want 1", got)
	}
}

// An accepted-but-unverified write still answers 201, and the production
// hooks log the WARN (controller ruling 1).
func TestServeWarnsOnUnverifiedWrite(t *testing.T) {
	n := startNode(t)
	n.fake.Unverified("Put", true)
	resp := n.req(t, http.MethodPut, "/v1/stores/files/objects/u.txt", strings.NewReader("hello"))
	_ = resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("PUT = %d", resp.StatusCode)
	}
	var found map[string]any
	for _, l := range n.out.lines(t) {
		if l["msg"] == "write result unverified" {
			found = l
		}
	}
	if found == nil || found["level"] != "WARN" || found["op"] != "Put" {
		t.Fatalf("no WARN line for the unverified write: %s", n.out.String())
	}
	if strings.Contains(n.out.String(), "u.txt") {
		t.Error("a log line carries the raw key")
	}
}

func TestReadDeadlineFailedHookLogsTypeOnly(t *testing.T) {
	var buf syncBuf
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	readDeadlineFailed(log)(errors.New("SENTINEL-DETAIL"))
	l := buf.lines(t)
	if len(l) != 1 || l[0]["level"] != "WARN" || l[0]["error_type"] != "*errors.errorString" {
		t.Fatalf("lines = %v", l)
	}
	if strings.Contains(buf.String(), "SENTINEL-DETAIL") {
		t.Error("the error text was logged")
	}
}

func TestServeListsWithSignedCursor(t *testing.T) {
	n := startNode(t)
	for _, k := range []string{"a", "b", "c"} {
		n.fake.PutRaw(k, []byte("x"), nil)
	}
	get := func(q string) (int, map[string]any) {
		resp := n.req(t, http.MethodGet, "/v1/stores/files/objects?"+q, nil)
		defer func() { _ = resp.Body.Close() }()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	st, page := get("limit=2")
	cur, _ := page["next_cursor"].(string)
	if st != 200 || cur == "" {
		t.Fatalf("page 1 = %d %v", st, page)
	}
	if st, page = get("limit=2&cursor=" + url.QueryEscape(cur)); st != 200 || page["next_cursor"] != nil {
		t.Fatalf("page 2 = %d %v", st, page)
	}
	if st, page = get("limit=2&cursor=" + url.QueryEscape(cur+"x")); st != 400 || page["code"] != "cursor_invalid" {
		t.Fatalf("bad cursor = %d %v", st, page)
	}
}

func TestNewListingRefusesBadKeyWithoutShowingIt(t *testing.T) {
	ring := config.Ring{{ID: "k", Key: config.Secret{}}}
	_, err := newListing(ring, obs.NewMetrics(), slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "RUMBUFS_CURSOR_KEY") {
		t.Fatalf("a bad key was accepted or the message lacks the variable: %v", err)
	}
}

func TestServeListGuardCountsAndWarns(t *testing.T) {
	n := startNode(t)
	n.fake.PutRaw("secret-prefix/a", []byte("x"), nil)
	calls := 0
	n.fake.SetListHook(func(backend.ListOptions, backend.ListPage) backend.ListPage {
		calls++
		return backend.ListPage{Truncated: true, NextToken: base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("!%03d", calls)))}
	})
	lr := n.req(t, http.MethodGet, "/v1/stores/files/objects?prefix=secret-prefix/", nil)
	_ = lr.Body.Close()
	if lr.StatusCode != 503 {
		t.Fatalf("status = %d", lr.StatusCode)
	}
	var found map[string]any
	for _, l := range n.out.lines(t) {
		if l["msg"] == "list guard tripped" {
			found = l
		}
	}
	if found == nil || found["level"] != "WARN" || found["guard"] != "hop_limit" || found["store"] != "files" {
		t.Fatalf("no WARN line for the guard trip: %s", n.out.String())
	}
	if strings.Contains(n.out.String(), "secret-prefix") {
		t.Error("a log line carries the prefix")
	}
	resp := n.req(t, http.MethodGet, "/metrics", nil)
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), `rumbufs_list_guard_trips_total{guard="hop_limit",store="files"} 1`) {
		t.Error("the guard metric was not counted")
	}
}

// TestServeIntake: a browser form with no API key uploads through a token
// minted by the running server, under the configured default lifetime and the
// limit per token, and gets a receipt only.
func TestServeIntake(t *testing.T) {
	n := startNode(t, "RUMBUFS_TOKENS__INTAKE_DEFAULT_TTL=2m",
		"RUMBUFS_TOKENS__UPLOAD_RATE_LIMIT__PER_SECOND=0.001", "RUMBUFS_TOKENS__UPLOAD_RATE_LIMIT__BURST=2")
	r, err := http.NewRequest(http.MethodPost, n.url("/v1/stores/files/upload-tokens"),
		strings.NewReader(`{"prefix":"kyc/","types":["image/png"],"bound_meta":"case-7"}`))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+n.apiKey)
	r.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	err = json.NewDecoder(resp.Body).Decode(&out)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("mint = %d (%v)", resp.StatusCode, err)
	}
	if left := time.Until(out.ExpiresAt); left > 2*time.Minute || left < time.Minute {
		t.Errorf("lifetime = %v, want the configured 2m", left)
	}
	for i, want := range []int{201, 415, 429} {
		data := "\x89PNG\r\n\x1a\nrest"
		if want == 415 {
			data = "<html><script>"
		}
		body := "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"passport.png\"\r\nContent-Type: image/png\r\n\r\n" + data + "\r\n--b--\r\n"
		resp, err := http.Post(n.url("/v1/u/"+out.Token), "multipart/form-data; boundary=b", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		err = json.NewDecoder(resp.Body).Decode(&got)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != want {
			t.Errorf("upload %d = %d %v (%v), want %d", i+1, resp.StatusCode, got, err, want)
		}
		if want == 201 && (len(got) != 4 || got["size_bytes"] != float64(len(data)) || got["classification"] != "pii") {
			t.Errorf("receipt = %v", got)
		}
	}
	logs := n.out.String()
	if !strings.Contains(logs, `"msg":"object.created"`) || !strings.Contains(logs, `"bound_meta":"case-7"`) || !strings.Contains(logs, `"event":"intake.upload"`) {
		t.Error("the upload was not announced and audited")
	}
	for _, s := range []string{out.Token, "passport.png", "kyc/"} {
		if strings.Contains(logs, s) {
			t.Error("the token, file name or prefix reached the logs")
		}
	}
}

func TestServeSweeps(t *testing.T) {
	uploads := func(n *node) {
		t.Helper()
		k, err := key.Parse("a")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := n.fake.CreateMultipart(context.Background(), k, backend.PutOptions{}); err != nil {
			t.Fatal(err)
		}
		n.fake.AgeUploads(49 * time.Hour)
	}
	n := startNode(t, "RUMBUFS_SWEEPER__INTERVAL=20ms")
	uploads(n)
	eventually(t, "the old upload to go", func() bool { return n.fake.OpenUploads() == 0 })
	eventually(t, "the metric", func() bool {
		resp := n.req(t, http.MethodGet, "/metrics", nil)
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return strings.Contains(string(b), `rumbufs_sweeper_uploads_total{result="aborted",store="files"} 1`)
	})
	n.cancel()
	if code := n.wait(t); code != 0 {
		t.Errorf("exit %d", code)
	}
	sweeps := len(n.fake.Calls())
	time.Sleep(100 * time.Millisecond)
	if len(n.fake.Calls()) != sweeps {
		t.Error("it still sweeps after the exit")
	}
	var announced, audited bool
	for _, l := range n.out.lines(t) {
		announced = announced || l["stores"] == "files" && l["max_age"] == "48h0m0s"
		audited = audited || l["event"] == "upload.abort" && l["outcome"] == "allow"
	}
	if !announced || !audited {
		t.Errorf("announced %v, audited %v", announced, audited)
	}

	off := startNode(t, "RUMBUFS_SWEEPER__INTERVAL=1ms", "RUMBUFS_STORES__FILES__SWEEP_MULTIPART=false")
	uploads(off)
	time.Sleep(50 * time.Millisecond)
	for _, c := range off.fake.Calls() {
		if strings.HasPrefix(c, "ListMultipartUploads") {
			t.Fatal("a store that is switched off was listed")
		}
	}
	if strings.Contains(off.out.String(), "sweeping") {
		t.Error("the log says it sweeps")
	}
}

// TestServeDirectTransferSettings: the two store settings for presigned URLs
// reach the driver and the routes.
func TestServeDirectTransferSettings(t *testing.T) {
	cfg, _, err := config.Load(config.Sources{Environ: []string{
		"RUMBUFS_DEV=true", "RUMBUFS_STORES__FILES__PRESET=garage", "RUMBUFS_STORES__FILES__BUCKET=bkt", "RUMBUFS_STORES__FILES__REGION=r",
		"RUMBUFS_STORES__FILES__PATH_STYLE=true", "RUMBUFS_STORES__FILES__PRESIGN_ENDPOINT=https://files.example.com",
		"RUMBUFS_STORES__FILES__ACCESS_KEY_ID=AKIDEXAMPLEVALUE", "RUMBUFS_STORES__FILES__SECRET_ACCESS_KEY=SECRETEXAMPLEVALUE",
	}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := newS3("files", cfg.Stores["files"])
	if err != nil {
		t.Fatal(err)
	}
	k, _ := key.Parse("a")
	if p, err := b.PresignGet(context.Background(), k, backend.PresignGetOptions{}, time.Minute); err != nil || !strings.HasPrefix(p.URL, "https://files.example.com/bkt/a?") {
		t.Errorf("presigned %q, %v", p.URL, err)
	}

	caps := memfake.New().Capabilities()
	caps.ConditionalPut = false
	for setting, want := range map[string]int{"false": 501, "true": 200} {
		n := startNodeOn(t, memfake.NewWithCaps(caps).Serve(t), "RUMBUFS_STORES__FILES__ALLOW_REUSABLE_UPLOAD_URLS="+setting)
		req, _ := http.NewRequest(http.MethodPost, "http://"+n.addr+"/v1/stores/files/presign/put", strings.NewReader(`{"key":"a"}`))
		req.Header.Set("Authorization", "Bearer "+n.apiKey)
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != want {
			t.Errorf("allowed %s: %d, want %d", setting, r.StatusCode, want)
		}
	}
}

// TestServeHeaderLimit: a request with more than 64 KiB of headers is refused
// before any handler sees it.
func TestServeHeaderLimit(t *testing.T) {
	n := startNode(t)
	send := func(size int) int {
		r, err := http.NewRequest(http.MethodGet, n.url("/version"), http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 8 {
			r.Header.Set(fmt.Sprintf("X-Fill-%d", i), strings.Repeat("a", size/8))
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := send(32 << 10); code != 200 {
		t.Errorf("32 KiB of headers = %d", code)
	}
	// net/http allows 4 KiB on top of the limit.
	if code := send(72 << 10); code != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("72 KiB of headers = %d, want 431", code)
	}
	if n := strings.Count(n.out.String(), `"route":"/version"`); n != 1 {
		t.Errorf("%d requests reached a handler, want 1", n)
	}
}
