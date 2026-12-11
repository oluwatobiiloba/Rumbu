// Spike S4: can an object key travel byte-identically in the URL path through
// chi, nginx, Caddy and a generated TypeScript client? Throwaway code; no unit tests.
//
//	go run ./s4keys serve [addr]        spike server (default 127.0.0.1:18080)
//	go run ./s4keys corpus <dir>        write corpus.txt (Go-quoted) and corpus.json
//	go run ./s4keys run                 send the corpus raw to every target, print tables
//	go run ./s4keys bucket              put/head/get/list every corpus key on each configured real provider (aws, r2)
package main

import (
	"bufio"
	"bytes"
	"context"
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

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/go-chi/chi/v5"

	"github.com/oluwatobiiloba/rumbu/spikes/harness"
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
		fmt.Println("usage: serve [addr] | corpus <dir> | run | bucket")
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
	case "bucket":
		bucketAll()
	}
}

// bucketAll round-trips every corpus key through the configured S3 providers:
// PutObject, HeadObject, GetObject (body compared) and ListObjectsV2 (key
// compared byte for byte). Keys sit under a per-run prefix; the 1024 and 1025
// byte cases are sized so the whole key, prefix included, is 1024 or 1025 bytes.
func bucketAll() {
	ts, err := harness.Targets()
	if err != nil {
		fmt.Println("targets:", harness.Redact(err.Error()))
		os.Exit(1)
	}
	for _, t := range ts {
		bucketTarget(t)
	}
}

type brow struct {
	name, want, put, head, get string
	full                       string
	stored, attempted          bool
}

func bucketTarget(t harness.Target) {
	pfx := harness.Prefix("s4")
	var rows []brow
	normKeys := []string{pfx + "norm/caf\u00e9", pfx + "norm/cafe\u0301"}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		n := 0
		for _, r := range rows {
			if r.stored || r.attempted {
				n++
				_, _ = t.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &t.Bucket, Key: aws.String(r.full)})
			}
		}
		for _, k := range normKeys {
			_, _ = t.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &t.Bucket, Key: aws.String(k)})
		}
		fmt.Printf("cleanup %s: deleted %d keys (+%d normalization-probe keys)\n", t.Name, n, len(normKeys))
	}()
	short := func(e error) string {
		m := harness.Redact(e.Error())
		if i := strings.Index(m, "RequestID"); i > 0 {
			m = m[:i] + "..." + m[strings.LastIndex(m, ", ")+1:]
		}
		if len(m) > 300 {
			m = m[:300] + "..."
		}
		return strings.ReplaceAll(m, "|", `\|`)
	}
	for _, c := range corpus() {
		key := c.Key
		switch c.Name {
		case "1024 bytes":
			key = strings.Repeat("k", 1024-len(pfx))
		case "1025 bytes":
			key = strings.Repeat("k", 1025-len(pfx))
		}
		r := brow{name: strings.ReplaceAll(c.Name, "|", `\|`), want: c.Want, full: pfx + key, head: "-", get: "-"}
		body := []byte("body:" + c.Name)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		r.attempted = true
		_, perr := t.Client.PutObject(ctx, &s3.PutObjectInput{Bucket: &t.Bucket, Key: &r.full, Body: bytes.NewReader(body)})
		if perr != nil {
			r.put = "rejected: " + short(perr)
			cancel()
			rows = append(rows, r)
			continue
		}
		r.put, r.stored = "ok", true
		r.head, r.get = "ok", "ok"
		hd, herr := t.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &t.Bucket, Key: &r.full})
		if herr != nil {
			r.head = "ERR " + short(herr)
		} else if aws.ToInt64(hd.ContentLength) != int64(len(body)) {
			r.head = "WRONG SIZE"
		}
		g, gerr := t.Client.GetObject(ctx, &s3.GetObjectInput{Bucket: &t.Bucket, Key: &r.full})
		if gerr != nil {
			r.get = "ERR " + short(gerr)
		} else {
			b, _ := io.ReadAll(io.LimitReader(g.Body, 4096))
			g.Body.Close()
			if !bytes.Equal(b, body) {
				r.get = "BODY MISMATCH"
			}
		}
		cancel()
		rows = append(rows, r)
	}
	// one listing of the prefix; compare against every stored key byte for byte
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	listed := map[string]bool{}
	nListed := 0
	var tok *string
	var lerr error
	for {
		lo, e := t.Client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &t.Bucket, Prefix: aws.String(pfx), ContinuationToken: tok, EncodingType: s3types.EncodingTypeUrl})
		if e != nil {
			lerr = e
			break
		}
		for _, o := range lo.Contents {
			// EncodingType=url: the SDK leaves keys encoded, so decode here (+ is a space).
			k, derr := url.QueryUnescape(aws.ToString(o.Key))
			if derr != nil {
				k = "<undecodable:" + aws.ToString(o.Key) + ">"
			}
			listed[k] = true
			nListed++
		}
		if !aws.ToBool(lo.IsTruncated) {
			break
		}
		tok = lo.NextContinuationToken
	}
	fmt.Printf("### %s bucket round-trip (keys under a per-run prefix of %d bytes)\n\n", t.Name, len(pfx))
	if lerr != nil {
		fmt.Println("list error:", short(lerr))
	}
	fmt.Println("| Case | Full key bytes | Put | Head | Get | List returns the same key | Verdict |")
	fmt.Println("| --- | --- | --- | --- | --- | --- | --- |")
	missing := 0
	for _, r := range rows {
		ls, v := "-", ""
		if r.stored {
			ls = "yes"
			if !listed[r.full] {
				ls = "NO"
				missing++
			}
			if r.head == "ok" && r.get == "ok" && ls == "yes" {
				v = "round-trips"
			} else {
				v = "BROKEN"
			}
			if r.want == "400" {
				v += " (local rule wants 400; provider stored it)"
			}
		} else {
			v = "rejected by provider"
			if r.want == "ok" {
				v += " (UNEXPECTED: local rule wants ok)"
			}
		}
		fmt.Printf("| %s | %d | %s | %s | %s | %s | %s |\n", r.name, len(r.full), r.put, r.head, r.get, ls, v)
	}
	fmt.Printf("\nlist %s: listed %d keys under the prefix, stored keys missing from the listing: %d\n", t.Name, nListed, missing)
	normProbe(t, normKeys)
}

// normProbe puts an NFC and an NFD spelling of "cafe" with different bodies and
// reads both back: two distinct keys must return two distinct bodies.
func normProbe(t harness.Target, keys []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	bodies := []string{"body-NFC", "body-NFD"}
	labels := []string{"NFC", "NFD"}
	for i, k := range keys {
		if _, err := t.Client.PutObject(ctx, &s3.PutObjectInput{Bucket: &t.Bucket, Key: aws.String(k), Body: strings.NewReader(bodies[i])}); err != nil {
			fmt.Printf("normalization probe %s: put %s failed\n", t.Name, labels[i])
			return
		}
	}
	var got []string
	for i, k := range keys {
		g, err := t.Client.GetObject(ctx, &s3.GetObjectInput{Bucket: &t.Bucket, Key: aws.String(k)})
		if err != nil {
			got = append(got, labels[i]+" key -> error")
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(g.Body, 64))
		g.Body.Close()
		got = append(got, labels[i]+" key -> "+string(b))
	}
	lo, err := t.Client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &t.Bucket, Prefix: aws.String(keys[0][:strings.LastIndex(keys[0], "/")+1])})
	n := -1
	if err == nil {
		n = len(lo.Contents)
	}
	verdict := "distinct keys"
	if got[0] != "NFC key -> body-NFC" || got[1] != "NFD key -> body-NFD" || n != 2 {
		verdict = "NFC and NFD spellings are NOT kept distinct"
	}
	fmt.Printf("normalization probe %s: put NFC (body-NFC) then NFD (body-NFD); %s; %d keys listed under the probe prefix: %s\n", t.Name, strings.Join(got, "; "), n, verdict)
}
