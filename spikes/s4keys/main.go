// Spike S4: can an object key travel byte-identically in the URL path through
// chi, nginx, Caddy and a generated TypeScript client? Throwaway code; no unit tests.
//
//	go run ./s4keys serve [addr]        spike server (default 127.0.0.1:18080)
//	go run ./s4keys corpus <dir>        write corpus.txt (Go-quoted) and corpus.json
//	go run ./s4keys run                 send the corpus raw to every target, print tables
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

type kc struct {
	Name string `json:"name"`
	Key  string `json:"key"`
	Want string `json:"want"` // "ok" or "400" (what a correct server does with this key)
}

func corpus() []kc {
	long := func(n int) string { return strings.Repeat("k", n) }
	return []kc{
		{"a", "a", "ok"}, {"a/b", "a/b", "ok"}, {"a//b", "a//b", "ok"}, {"a/b/", "a/b/", "ok"}, {"/a", "/a", "ok"},
		{"a%2Fb (literal %)", "a%2Fb", "ok"}, {"100%", "100%", "ok"}, {"a+b", "a+b", "ok"}, {"a b", "a b", "ok"},
		{"a?b", "a?b", "ok"}, {"a#b", "a#b", "ok"}, {"a;b", "a;b", "ok"}, {`a\b`, `a\b`, "ok"},
		{"café NFC", "café", "ok"}, {"café NFD", "café", "ok"}, {"日本/語", "日本/語", "ok"}, {"emoji", "😀", "ok"},
		{"a/./b", "a/./b", "ok"}, {"a/../b", "a/../b", "ok"},
		{".", ".", "ok"}, {"..", "..", "ok"}, {"./a", "./a", "ok"}, {"../a", "../a", "ok"},
		{"a/.", "a/.", "ok"}, {"a/..", "a/..", "ok"}, {"a/../../b", "a/../../b", "ok"},
		{"1024 bytes", long(1024), "ok"}, {"1025 bytes", long(1025), "400"},
		{`a\x7fb`, "a\x7fb", "400"},
		{`a\x00b (added)`, "a\x00b", "400"}, {`a\x1fb (added)`, "a\x1fb", "400"},
	}
}

// encode percent-encodes like JS encodeURIComponent (unreserved: A-Za-z0-9 - _ . ! ~ * ' ( ) ).
// keepSlash leaves "/" literal (E1).
func encode(s string, keepSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			strings.IndexByte("-_.!~*'()", c) >= 0, keepSlash && c == '/':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

type echo struct {
	Route      string `json:"route"`
	RequestURI string `json:"request_uri"`
	RawPath    string `json:"raw_path"`
	Path       string `json:"path"`
	Wildcard   string `json:"wildcard"`
	RawQuery   string `json:"raw_query"`
	KeyHex     string `json:"key_hex"`
	KeyGo      string `json:"key_go"`
	URIKeyHex  string `json:"uri_key_hex"`
	Status     int    `json:"status"`
	Reason     string `json:"reason,omitempty"`
}

func validate(k string) string {
	if len(k) > 1024 {
		return "key longer than 1024 bytes"
	}
	for i := 0; i < len(k); i++ {
		if k[i] < 0x20 || k[i] == 0x7f {
			return fmt.Sprintf("control byte 0x%02x", k[i])
		}
	}
	return ""
}

func handler(w http.ResponseWriter, r *http.Request) {
	e := echo{Route: chi.RouteContext(r.Context()).RoutePattern(), RequestURI: r.RequestURI,
		RawPath: r.URL.RawPath, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Status: 200}
	var key string
	if e.Route == "/v1/stores/{store}/objects" {
		key = r.URL.Query().Get("key")
	} else {
		e.Wildcard = chi.URLParam(r, "*")
		key = e.Wildcard
		if r.URL.RawPath != "" { // chi routes on RawPath, so the wildcard is still escaped
			k, err := url.PathUnescape(e.Wildcard)
			if err != nil {
				e.Status, e.Reason = 400, "bad escape: "+err.Error()
			}
			key = k
		}
		// independent decode straight from the raw request target
		p := r.RequestURI
		if i := strings.IndexByte(p, '?'); i >= 0 {
			p = p[:i]
		}
		for _, m := range []string{"/objects/", "/access/"} {
			if i := strings.Index(p, m); i >= 0 {
				u, _ := url.PathUnescape(p[i+len(m):])
				e.URIKeyHex = hex.EncodeToString([]byte(u))
			}
		}
	}
	e.KeyHex, e.KeyGo = hex.EncodeToString([]byte(key)), fmt.Sprintf("%q", trunc(key))
	if why := validate(key); why != "" && e.Status == 200 {
		e.Status, e.Reason = 400, why
	}
	w.Header().Set("X-Spike", "1")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	json.NewEncoder(w).Encode(e)
}

func trunc(s string) string {
	if len(s) > 40 {
		return fmt.Sprintf("%s...(len %d)", s[:12], len(s))
	}
	return s
}

func serve(addr string) {
	r := chi.NewRouter() // deliberately no RedirectSlashes / StripSlashes
	for _, p := range []string{"/v1/stores/{store}/objects/*", "/v1/stores/{store}/access/*", "/v1/stores/{store}/objects"} {
		r.Get(p, handler)
	}
	fmt.Println("listening", addr)
	srv := &http.Server{Addr: addr, Handler: r} // no ServeMux: nothing cleans the path
	fmt.Println(srv.ListenAndServe())
}

// raw sends one GET with the exact target bytes, no client-side normalisation.
func raw(addr, target string) (status int, spike bool, e echo, body string, err error) {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, addr)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	body = string(b)
	status, spike = resp.StatusCode, resp.Header.Get("X-Spike") == "1"
	if spike {
		json.Unmarshal(b, &e)
	}
	return
}

var targets = []struct{ Name, Addr string }{
	{"direct", "127.0.0.1:18080"}, {"nginx-A", "127.0.0.1:18081"}, {"nginx-B", "127.0.0.1:18082"},
	{"nginx-C", "127.0.0.1:18083"}, {"caddy", "127.0.0.1:18084"},
}

func classify(want string, intended string, status int, spike bool, e echo, err error) (cell, detail string) {
	if err != nil {
		return "ERR", err.Error()
	}
	if !spike {
		d := fmt.Sprintf("status %d from proxy, server not reached", status)
		if status == 400 {
			return "400", d
		}
		return fmt.Sprintf("ERR%d", status), d
	}
	got, _ := hex.DecodeString(e.KeyHex)
	if string(got) != intended {
		return "REWRITE", fmt.Sprintf("delivered key %q (hex %s), status %d", trunc(string(got)), trunc(e.KeyHex), status)
	}
	if want == "400" && status == 400 {
		return "400", ""
	}
	if want == "ok" && status == 200 {
		return "ok", ""
	}
	return fmt.Sprintf("ERR%d", status), "unexpected status with identical key"
}

func runAll() {
	cs := corpus()
	encs := []string{"E1", "E2", "E3"}
	target := func(enc, route, key string) string {
		switch enc {
		case "E1":
			return "/v1/stores/s/" + route + "/" + encode(key, true)
		case "E2":
			return "/v1/stores/s/" + route + "/" + encode(key, false)
		}
		return "/v1/stores/s/objects?key=" + encode(key, false)
	}
	fmt.Println("## raw observations (non-ok cells, and uri-vs-chi cross-check failures)")
	cells := map[string]map[string]string{}
	for _, t := range targets {
		cells[t.Name] = map[string]string{}
		for _, c := range cs {
			for _, enc := range encs {
				tg := target(enc, "objects", c.Key)
				st, sp, e, body, err := raw(t.Addr, tg)
				cell, d := classify(c.Want, c.Key, st, sp, e, err)
				cells[t.Name][c.Name+"|"+enc] = cell
				if cell != "ok" && !(cell == "400" && d == "") || (sp && enc != "E3" && e.URIKeyHex != e.KeyHex) {
					fmt.Printf("%s %s %q: cell=%s %s | sent %q | server saw request_uri=%q raw_path=%q path=%q wildcard=%q key=%s | uri_key_hex==key_hex:%v | body=%s\n",
						t.Name, enc, c.Name, cell, d, trunc(tg), trunc(e.RequestURI), trunc(e.RawPath), trunc(e.Path), trunc(e.Wildcard), e.KeyGo, e.URIKeyHex == e.KeyHex, trunc(body))
				}
				if cell == "400" && d == "" {
					fmt.Printf("%s %s %q: cell=400 (server) reason=%q | delivered key %s | server saw request_uri=%q\n", t.Name, enc, c.Name, e.Reason, e.KeyGo, trunc(e.RequestURI))
				}
			}
		}
	}
	// /access route smoke: same corpus, direct only, E1+E2
	diff := 0
	for _, c := range cs {
		for _, enc := range []string{"E1", "E2"} {
			st, sp, e, _, err := raw(targets[0].Addr, target(enc, "access", c.Key))
			cell, _ := classify(c.Want, c.Key, st, sp, e, err)
			if cell != cells["direct"][c.Name+"|"+enc] {
				diff++
				fmt.Printf("access route differs from objects route: %s %s %s vs %s\n", enc, c.Name, cell, cells["direct"][c.Name+"|"+enc])
			}
		}
	}
	fmt.Printf("access-route cells differing from objects-route (direct, E1+E2): %d\n\n", diff)
	for _, t := range targets {
		fmt.Printf("### %s\n\n| Case | E1 | E2 | E3 |\n| --- | --- | --- | --- |\n", t.Name)
		for _, c := range cs {
			fmt.Printf("| %s | %s | %s | %s |\n", strings.ReplaceAll(strings.ReplaceAll(c.Name, "|", `\|`), "`", ""),
				cells[t.Name][c.Name+"|E1"], cells[t.Name][c.Name+"|E2"], cells[t.Name][c.Name+"|E3"])
		}
		fmt.Println()
	}
}

func writeCorpus(dir string) {
	cs := corpus()
	var txt strings.Builder
	for _, c := range cs {
		fmt.Fprintf(&txt, "%q\n", c.Key)
	}
	os.WriteFile(filepath.Join(dir, "corpus.txt"), []byte(txt.String()), 0o644)
	j, _ := json.MarshalIndent(cs, "", " ")
	os.WriteFile(filepath.Join(dir, "corpus.json"), j, 0o644)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: serve [addr] | corpus <dir> | run")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		a := "127.0.0.1:18080"
		if len(os.Args) > 2 {
			a = os.Args[2]
		}
		serve(a)
	case "corpus":
		writeCorpus(os.Args[2])
	case "run":
		runAll()
	}
}
