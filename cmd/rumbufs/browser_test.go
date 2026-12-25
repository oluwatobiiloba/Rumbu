//go:build browser

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The browser tests run a real browser against the real server on the
// in-memory store. They cover what only a browser decides: cross-origin
// access, and whether a stored page runs. The storage side of the same routes
// is in the compat suite (HTTP-INTAKE, HTTP-SIGNED-GET). test/browser/run.sh
// fetches a pinned browser and runs them.

type browserCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// site is the web server of an app: it serves the page and hands its calls to
// the test's goroutine, which runs visit.
type site struct {
	origin   string
	job      chan any            // the answer to GET /job.
	receipts chan map[string]any // what the page sends to POST /uploaded,
	answers  chan any            // and what it gets back.
	results  chan []browserCheck
	done     chan struct{} // closed when the test ends, so no handler waits on.
	// Beacons that a stored page sent because its script ran.
	ranHere, ranOnRumbuFS atomic.Int64
}

// storedPage is a web page that reports to s when its script runs.
func (s *site) storedPage(from string) string {
	return `<!doctype html><script>new Image().src = "` + s.origin + `/ran?from=` + from + `"</script>`
}

func newSite(t *testing.T) *site {
	t.Helper()
	s := &site{job: make(chan any, 1), receipts: make(chan map[string]any), answers: make(chan any), results: make(chan []browserCheck, 1), done: make(chan struct{})}
	mux := http.NewServeMux()
	mux.Handle("GET /page.html", http.FileServer(http.Dir("testdata/browser")))
	reply := func(w http.ResponseWriter, from chan any) {
		select {
		case v := <-from:
			_ = json.NewEncoder(w).Encode(v)
		case <-s.done:
		}
	}
	mux.HandleFunc("GET /job", func(w http.ResponseWriter, _ *http.Request) { reply(w, s.job) })
	mux.HandleFunc("GET /stored.html", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, s.storedPage("here")) })
	mux.HandleFunc("GET /ran", func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("from") == "here" {
			s.ranHere.Add(1)
		} else {
			s.ranOnRumbuFS.Add(1)
		}
	})
	mux.HandleFunc("POST /uploaded", func(w http.ResponseWriter, r *http.Request) {
		var receipt map[string]any
		_ = json.NewDecoder(r.Body).Decode(&receipt)
		select {
		case s.receipts <- receipt:
			reply(w, s.answers)
		case <-s.done:
		}
	})
	mux.HandleFunc("POST /result", func(_ http.ResponseWriter, r *http.Request) {
		var c []browserCheck
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			c = []browserCheck{{Name: "the page's result", Detail: err.Error()}}
		}
		select {
		case s.results <- c:
		case <-s.done:
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(func() { close(s.done); srv.Close() })
	// A host name of its own makes the page cross-site, not only cross-origin.
	s.origin = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	return s
}

// visit opens the site's page in the browser, gives it job and reports its
// checks. uploaded answers the page once it has a receipt. The browser stays
// open until the test ends.
func (s *site) visit(t *testing.T, job any, uploaded func(receipt map[string]any) any) {
	t.Helper()
	s.job <- job
	bin := os.Getenv("RUMBUFS_BROWSER")
	if bin == "" {
		t.Fatal("RUMBUFS_BROWSER must name a Chrome or Chromium binary. test/browser/run.sh fetches a pinned one")
	}
	// Not t.TempDir: a helper process of the browser can still write to its
	// profile for a moment after the browser has exited.
	profile, err := os.MkdirTemp("", "rumbufs-browser-")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--headless", "--user-data-dir=" + profile, "--no-first-run", "--no-default-browser-check", "--disable-gpu",
		"--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-extensions",
	}
	if os.Getenv("CI") != "" {
		// CI's kernel refuses the sandbox to a browser that was not installed as
		// a package. The browser opens nothing but this test's own pages.
		args = append(args, "--no-sandbox")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, append(args, s.origin+"/page.html")...) //nolint:gosec // the browser the developer named.
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	var out syncBuf
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() { cancel(); <-exited; _ = os.RemoveAll(profile) })

	timeout := time.After(60 * time.Second)
	for {
		select {
		case r := <-s.receipts:
			s.answers <- uploaded(r)
		case checks := <-s.results:
			if len(checks) == 0 {
				t.Fatal("the page checked nothing")
			}
			for _, c := range checks {
				if !c.OK {
					t.Errorf("in the browser: %s: %s", c.Name, c.Detail)
				}
			}
			return
		case <-exited:
			t.Fatalf("the browser ended early:\n%s", out.String())
		case <-timeout:
			t.Fatalf("no result from the page:\n%s", out.String())
		}
	}
}

// api sends a request with the API key and decodes the JSON answer.
func (n *node) api(t *testing.T, method, path, contentType, body string, want int) map[string]any {
	t.Helper()
	req, err := http.NewRequest(method, n.url(path), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+n.apiKey)
	req.Header.Set("Content-Type", contentType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s: status %d: %s", method, resp.StatusCode, b)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (n *node) mint(t *testing.T, what string, body map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return n.api(t, http.MethodPost, "/v1/stores/files/"+what, "application/json", string(b), http.StatusOK)
}

func (n *node) uploadURL(t *testing.T) string {
	t.Helper()
	tok, _ := n.mint(t, "upload-tokens", map[string]any{"prefix": "inbox/", "types": []string{"image/png"}})["token"].(string)
	return n.url("/v1/u/" + tok)
}

func (n *node) downloadURL(t *testing.T, k string) string {
	t.Helper()
	u, _ := n.mint(t, "download-urls", map[string]any{"key": k})["url"].(string)
	return n.url(u)
}

// inbox lists what intake stored, with the access state of each file.
func (n *node) inbox(t *testing.T) (files []map[string]any) {
	t.Helper()
	entries, _ := n.api(t, http.MethodGet, "/v1/stores/files/objects?prefix=inbox/&include=access", "", "", http.StatusOK)["entries"].([]any)
	for _, e := range entries {
		m, _ := e.(map[string]any)
		files = append(files, m)
	}
	return files
}

// TestBrowser: a page of another origin uploads through intake and downloads
// through a signed URL. The receipt opens nothing, and nothing the page sends
// changes the visibility or the class.
func TestBrowser(t *testing.T) {
	app := newSite(t)
	n := startNode(t, "RUMBUFS_TOKENS__CORS_ORIGINS="+app.origin)
	n.api(t, http.MethodPut, "/v1/stores/files/objects/page.html", "text/html", app.storedPage("rumbufs"), http.StatusCreated)
	upload := n.uploadURL(t)
	var opens map[string]string
	app.visit(t, map[string]any{"upload": upload, "stored_page": n.downloadURL(t, "page.html")}, func(receipt map[string]any) any {
		id, _ := receipt["object_id"].(string)
		var k string
		for _, f := range n.inbox(t) { // the app's server finds the file by listing its inbox.
			if size, _ := f["size"].(float64); size == receipt["size_bytes"] {
				k, _ = f["key"].(string)
			}
		}
		if id == "" || k == "" {
			t.Fatalf("no file for the receipt %v", receipt)
		}
		token := strings.TrimPrefix(upload, n.url("/v1/u/"))
		opens = map[string]string{
			"the upload URL":                 upload,
			"the token as a download":        n.url("/v1/d/" + token),
			"the object ID as a download":    n.url("/v1/d/" + id),
			"the object ID, public":          n.url("/p/files/inbox/" + id),
			"the object ID, API":             n.url("/v1/stores/files/objects/inbox%2F" + id),
			"the key, public":                n.url("/p/files/" + k),
			"the key, API":                   n.url("/v1/stores/files/objects/" + url.PathEscape(k)),
			"the inbox":                      n.url("/v1/stores/files/objects?prefix=inbox/"),
			"the upload URL's complete step": upload + "/complete",
		}
		return map[string]any{"opens": opens, "download": n.downloadURL(t, k)}
	})

	eventually(t, "the frame on the page's own origin to run", func() bool { return app.ranHere.Load() == 1 })
	time.Sleep(500 * time.Millisecond) // the other frame was opened first.
	if app.ranOnRumbuFS.Load() != 0 {
		t.Error("a stored page ran in the browser")
	}
	files := n.inbox(t)
	if len(files) != 2 {
		t.Errorf("%d files in the inbox, want 2", len(files))
	}
	for _, f := range files {
		k, _ := f["key"].(string)
		a, _ := f["access"].(map[string]any)
		if a["visibility"] != "private" || a["classification"] != "pii" || strings.Contains(k, "public") {
			t.Errorf("stored under %q with access %v", k, a)
		}
	}
	// The browser hides most refusals from the page, so ask again without one.
	for name, u := range opens {
		resp, err := http.Get(u) //nolint:gosec // a URL of the server this test started.
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode < 400 || bytes.Contains(b, []byte("PNG")) {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
}

// TestBrowserOtherOrigin: a page whose origin is not on the list gets nothing.
func TestBrowserOtherOrigin(t *testing.T) {
	app, stranger := newSite(t), newSite(t)
	n := startNode(t, "RUMBUFS_TOKENS__CORS_ORIGINS="+app.origin)
	n.api(t, http.MethodPut, "/v1/stores/files/objects/a.txt", "text/plain", "private", http.StatusCreated)
	stranger.visit(t, map[string]any{"stranger": true, "upload": n.uploadURL(t), "download": n.downloadURL(t, "a.txt")}, nil)
	if files := n.inbox(t); len(files) != 0 {
		t.Errorf("%d files in the inbox, want none", len(files))
	}
}
