//go:build compat

package compat

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
)

// The cases in this file are the alpha.3 exit gate (ADR 0001 verification 1 to
// 6, ADR 0009 verification 6) against real stores. The server's config
// (startServer) holds two rules for every store, both class pii, both under
// the run prefix:
//
//	<run prefix>pubrule/**         a subtree whose objects the rule classes
//	<run prefix>lacc/*/ruled/**    the "ruled" folder inside each HTTP-LIST-ACCESS tree
//
// Every other key these cases write is outside both, so those cases run with
// zero rules. The public route's negative cache is off and its rate limit is
// 1000 per second (burst 1000), so each public request reaches the store.

// ruleMatches are the rule patterns for the run prefix p.
func ruleMatches(p string) []string {
	return []string{p + "pubrule/**", p + "lacc/*/ruled/**"}
}

// pubPath is the public route's path for a key: each segment escaped, the
// slashes kept.
func pubPath(target, k string) string {
	segs := strings.Split(k, "/")
	for i := range segs {
		segs[i] = url.PathEscape(segs[i])
	}
	return "/p/" + target + "/" + strings.Join(segs, "/")
}

// pub sends one anonymous GET to the public route.
func (e *httpEnv) pub(t *testing.T, k string, hdr map[string]string) apiResp {
	t.Helper()
	return e.anon(t, http.MethodGet, pubPath(e.target, k), hdr)
}

// anon sends one request with no API key and checks the answer against the
// OpenAPI contract. A failure never prints the target, which can hold a token.
func (e *httpEnv) anon(t *testing.T, method, target string, hdr map[string]string) apiResp {
	t.Helper()
	return e.anonBody(t, method, target, hdr, nil)
}

// anonBody is anon with a request body.
func (e *httpEnv) anonBody(t *testing.T, method, target string, hdr map[string]string, body []byte) apiResp {
	t.Helper()
	req, err := http.NewRequest(method, e.srv.base+target, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	for n, v := range hdr {
		req.Header.Set(n, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("anonymous %s: transport error", method)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("anonymous %s: reading the response: %v", method, err)
	}
	checkContract(t, method, req.URL.Path, resp, data)
	return apiResp{resp.StatusCode, resp.Header, data}
}

// putWith stores body under k through Rumbu with extra request headers.
func (e *httpEnv) putWith(t *testing.T, k, contentType, body string, hdr map[string]string) apiResp {
	t.Helper()
	sweep(t, e.target, k)
	h := map[string]string{"Content-Type": contentType}
	for n, v := range hdr {
		h[n] = v
	}
	return e.call(t, http.MethodPut, e.objectPath(k), h, []byte(body))
}

type accessInfo struct {
	Visibility           string `json:"visibility"`
	Classification       string `json:"classification"`
	ClassificationSource string `json:"classification_source"`
}

func (e *httpEnv) accessPath(k string) string {
	return "/v1/stores/" + e.target + "/access/" + url.PathEscape(k)
}

func (e *httpEnv) access(t *testing.T, k string) accessInfo {
	t.Helper()
	r := e.call(t, http.MethodGet, e.accessPath(k), nil, nil)
	e.want(t, "access GET", r, http.StatusOK)
	return decode[accessInfo](t, r)
}

// wantAccess asserts the access state of k.
func (e *httpEnv) wantAccess(t *testing.T, what, k, visibility, class, source string) {
	t.Helper()
	got := e.access(t, k)
	if got != (accessInfo{visibility, class, source}) {
		t.Errorf("%s: access = %+v, want %s/%s/%s", what, got, visibility, class, source)
	}
}

func (e *httpEnv) patchAccess(t *testing.T, k string, body map[string]string) apiResp {
	t.Helper()
	return e.call(t, http.MethodPatch, e.accessPath(k), jsonHdr, e.jsonBody(t, body))
}

// wantProblem asserts a problem answer with the status and code.
func (e *httpEnv) wantProblem(t *testing.T, what string, r apiResp, status int, code string) {
	t.Helper()
	if r.status != status {
		t.Errorf("%s: status %d, want %d", what, r.status, status)
		return
	}
	if got := decode[struct {
		Code string `json:"code"`
	}](t, r).Code; got != code {
		t.Errorf("%s: code %q, want %q", what, got, code)
	}
}

func (e *httpEnv) wantPublic404(t *testing.T, what, k string) {
	t.Helper()
	if r := e.pub(t, k, nil); r.status != http.StatusNotFound {
		t.Errorf("%s: public GET status %d, want 404", what, r.status)
	}
}

// sdkPut writes body under raw with the SDK, so the object carries exactly the
// metadata given and nothing Rumbu stamps.
func (e *httpEnv) sdkPut(t *testing.T, raw, contentType string, meta map[string]string, body string) {
	t.Helper()
	sweep(t, e.target, raw)
	if err := rawPut(opCtx(t), e.sdk, e.bucket, raw, sixHeaders{contentType: contentType}, meta, body); err != nil {
		t.Fatalf("SDK put: %v", errKind(err))
	}
}

func (e *httpEnv) copyOrMove(t *testing.T, op, src, dst string) apiResp {
	t.Helper()
	return e.call(t, http.MethodPost, "/v1/stores/"+e.target+"/"+op, jsonHdr,
		e.jsonBody(t, map[string]string{"source_key": src, "destination_key": dst}))
}

// payload is n bytes that differ from place to place, so a wrong range shows.
func payload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + i%23)
	}
	return b
}

// rawResp is an answer read straight off a socket.
type rawResp struct {
	status int
	names  []string // header names in wire order, without Date
	raw    []byte   // status line, headers without Date, and body
}

// rawGet sends one GET with the headers exactly as given and reads the answer
// without a client library: the status line, the header lines and a body of
// Content-Length bytes. The Date line is left out of raw and names.
func rawGet(t *testing.T, addr, path string, hdr [][2]string) rawResp {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatalf("raw GET: cannot connect")
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	var req strings.Builder
	req.WriteString("GET " + path + " HTTP/1.1\r\nHost: " + addr + "\r\n")
	for _, h := range hdr {
		req.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	req.WriteString("\r\n")
	if _, err := conn.Write([]byte(req.String())); err != nil {
		t.Fatalf("raw GET: write failed")
	}
	br := bufio.NewReader(conn)
	var out rawResp
	var raw bytes.Buffer
	length := 0
	for i := 0; ; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("raw GET: reading the head failed")
		}
		if i == 0 {
			f := strings.Fields(line)
			if len(f) < 2 {
				t.Fatalf("raw GET: no status line")
			}
			out.status, _ = strconv.Atoi(f[1])
			raw.WriteString(line)
			continue
		}
		if line == "\r\n" {
			raw.WriteString(line)
			break
		}
		name, value, _ := strings.Cut(line, ":")
		if strings.EqualFold(name, "Date") {
			continue
		}
		if strings.EqualFold(name, "Content-Length") {
			length, _ = strconv.Atoi(strings.TrimSpace(value))
		}
		out.names = append(out.names, name)
		raw.WriteString(line)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(br, body); err != nil {
		t.Fatalf("raw GET: reading the body failed")
	}
	raw.Write(body)
	out.raw = raw.Bytes()
	return out
}

// httpPub404 is the exit gate's first two clauses (ADR 0001 verification 6):
// a missing, an unstamped, a private, a wrong-case "Public" and a public
// object with the wrong-case class "PII" each get the one 404, byte for byte
// the missing-key answer (the Date line apart), whatever the request carries.
func httpPub404(t *testing.T, e *httpEnv) {
	base := testKey(t, "pub404-"+newUUID(t)+"/")
	content := string(payload(2048))
	objects := []struct{ name, key string }{
		{"missing", base + "missing"},
		{"unstamped", base + "unstamped"},
		{"private", base + "private"},
		{"stamped Public", base + "stamped-Public"},
		{"public with class PII", base + "public-PII"},
		{"public pii under a caller key", base + "public-pii-caller"},
		{"public sensitive", base + "public-sensitive"},
	}
	control := base + "public-control"
	e.sdkPut(t, objects[1].key, "text/plain", nil, content)
	e.putWith(t, objects[2].key, "text/plain", content, nil)
	e.sdkPut(t, objects[3].key, "text/plain", map[string]string{"rumbu-visibility": "Public", "rumbu-v": "1"}, content)
	e.sdkPut(t, objects[4].key, "text/plain", map[string]string{"rumbu-visibility": "public", "rumbu-classification": "PII", "rumbu-v": "1"}, content)
	e.sdkPut(t, objects[5].key, "text/plain", map[string]string{"rumbu-visibility": "public", "rumbu-classification": "pii", "rumbu-v": "1"}, content)
	e.sdkPut(t, objects[6].key, "text/plain", map[string]string{"rumbu-visibility": "public", "rumbu-classification": "sensitive", "rumbu-v": "1"}, content)
	// The positive control: an SDK-planted object that is legally public is
	// served, so the 404s above are not an artefact of how the objects are planted.
	e.sdkPut(t, control, "text/plain", map[string]string{"rumbu-visibility": "public", "rumbu-classification": "none", "rumbu-v": "1"}, content)
	if g := e.pub(t, control, nil); g.status != http.StatusOK || string(g.body) != content {
		t.Errorf("the SDK-planted public control: status %d, body match %v, want 200 and its body", g.status, string(g.body) == content)
	}

	variants := []struct {
		name string
		hdr  [][2]string
	}{
		{"plain", nil},
		{"Range 0-0", [][2]string{{"Range", "bytes=0-0"}}},
		{"Range past the end", [][2]string{{"Range", "bytes=999999-"}}},
		{"If-None-Match *", [][2]string{{"If-None-Match", "*"}}},
		{"If-Match", [][2]string{{"If-Match", `"x"`}}},
		{"If-Modified-Since", [][2]string{{"If-Modified-Since", "Mon, 02 Jan 2006 15:04:05 GMT"}}},
		{"If-Range and Range", [][2]string{{"If-Range", `"x"`}, {"Range", "bytes=0-0"}}},
	}
	addr := strings.TrimPrefix(e.srv.base, "http://")
	baseline := rawGet(t, addr, pubPath(e.target, objects[0].key), nil)
	if baseline.status != http.StatusNotFound {
		t.Fatalf("the missing-key answer is %d, want 404", baseline.status)
	}
	names := slices.Clone(baseline.names)
	sort.Strings(names)
	if !slices.Equal(names, []string{"Cache-Control", "Content-Length", "Content-Type"}) {
		t.Errorf("the 404 carries headers %v, want exactly Cache-Control, Content-Length and Content-Type", names)
	}
	for _, o := range objects {
		for _, v := range variants {
			got := rawGet(t, addr, pubPath(e.target, o.key), v.hdr)
			if !bytes.Equal(got.raw, baseline.raw) {
				t.Errorf("%s with %s: status %d and an answer that differs from the missing-key answer", o.name, v.name, got.status)
			}
		}
	}
}

// httpPubServe: a public object of class none is served with the right
// status, bytes and headers for a plain, a ranged and a conditional GET.
func httpPubServe(t *testing.T, e *httpEnv) {
	k := testKey(t, "pubserve-"+newUUID(t))
	data := payload(2048)
	r := e.putWith(t, k, "text/plain", string(data), map[string]string{"Rumbu-Visibility": "public"})
	e.want(t, "public PUT", r, http.StatusCreated)

	g := e.pub(t, k, nil)
	if g.status != http.StatusOK || !bytes.Equal(g.body, data) {
		t.Fatalf("public GET: status %d, body match %v", g.status, bytes.Equal(g.body, data))
	}
	etag := g.header.Get("ETag")
	if etag == "" || g.header.Get("Last-Modified") == "" {
		t.Errorf("200: ETag %q, Last-Modified present %v", etag, g.header.Get("Last-Modified") != "")
	}
	for n, want := range map[string]string{
		"Content-Type":            "text/plain",
		"Content-Length":          strconv.Itoa(len(data)),
		"Accept-Ranges":           "bytes",
		"Cache-Control":           "no-store",
		"Content-Disposition":     "attachment",
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "sandbox",
	} {
		if got := g.header.Get(n); got != want {
			t.Errorf("200 %s = %q, want %q", n, got, want)
		}
	}
	for _, n := range []string{"X-Robots-Tag", "Referrer-Policy"} {
		if g.header.Get(n) != "" {
			t.Errorf("200 carries %s for class none", n)
		}
	}

	p := e.pub(t, k, map[string]string{"Range": "bytes=10-19"})
	if p.status != http.StatusPartialContent || !bytes.Equal(p.body, data[10:20]) {
		t.Errorf("range 10-19: status %d, body match %v", p.status, bytes.Equal(p.body, data[10:20]))
	}
	if got, want := p.header.Get("Content-Range"), fmt.Sprintf("bytes 10-19/%d", len(data)); got != want {
		t.Errorf("206 Content-Range = %q, want %q", got, want)
	}
	if got := p.header.Get("Content-Length"); got != "10" {
		t.Errorf("206 Content-Length = %q, want 10", got)
	}
	if p.header.Get("ETag") != etag {
		t.Errorf("206 ETag differs from the 200")
	}

	n := e.pub(t, k, map[string]string{"If-None-Match": etag})
	if n.status != http.StatusNotModified || len(n.body) != 0 {
		t.Errorf("If-None-Match: status %d, body %d bytes, want an empty 304", n.status, len(n.body))
	}
	if n.header.Get("ETag") != etag || n.header.Get("Cache-Control") != "no-store" {
		t.Errorf("304 ETag or Cache-Control differs")
	}

	pf := e.pub(t, k, map[string]string{"If-Match": `"nope"`})
	if pf.status != http.StatusPreconditionFailed || len(pf.body) != 0 {
		t.Errorf("If-Match: status %d, body %d bytes, want an empty 412", pf.status, len(pf.body))
	}

	rs := e.pub(t, k, map[string]string{"Range": "bytes=999999-"})
	if rs.status != http.StatusRequestedRangeNotSatisfiable || len(rs.body) != 0 {
		t.Errorf("Range past the end: status %d, body %d bytes, want an empty 416", rs.status, len(rs.body))
	}
	if got, want := rs.header.Get("Content-Range"), fmt.Sprintf("bytes */%d", len(data)); got != want {
		t.Errorf("416 Content-Range = %q, want %q", got, want)
	}
}

// httpPubPII is ADR 0001's zero-rules cases 2, 3 and 4 (and the flip steps).
func httpPubPII(t *testing.T, e *httpEnv) {
	needs(t, e.target, "server_side_copy")
	base := testKey(t, "pubpii-"+newUUID(t)+"/")

	// Case 2: an unclassified private object, flipped, is served as class none.
	k := base + "plain"
	e.put(t, k, "text/plain", "flip me")
	e.wantAccess(t, "before the flip", k, "private", "pii", "default")
	r := e.patchAccess(t, k, map[string]string{"visibility": "public"})
	e.want(t, "flip of an unclassified object", r, http.StatusOK)
	if got := decode[accessInfo](t, r); got != (accessInfo{"public", "none", "default"}) {
		t.Errorf("the flip answered %+v, want public/none/default", got)
	}
	g := e.pub(t, k, nil)
	if g.status != http.StatusOK || string(g.body) != "flip me" {
		t.Errorf("public GET after the flip: status %d", g.status)
	}
	if g.header.Get("X-Robots-Tag") != "" || g.header.Get("Cache-Control") != "no-store" {
		t.Errorf("a class none object is served hardened or cached: X-Robots-Tag %q, Cache-Control %q", g.header.Get("X-Robots-Tag"), g.header.Get("Cache-Control"))
	}

	// Case 3: an explicit pii object under a caller key cannot be public.
	kp := base + "explicit-pii"
	e.want(t, "PUT with class pii", e.putWith(t, kp, "text/plain", "pii", map[string]string{"Rumbu-Classification": "pii"}), http.StatusCreated)
	e.wantAccess(t, "explicit pii", kp, "private", "pii", "object")
	e.wantProblem(t, "flip of pii under a caller key", e.patchAccess(t, kp, map[string]string{"visibility": "public"}), http.StatusConflict, "public_pii_needs_opaque_key")
	e.wantPublic404(t, "after the refused flip", kp)
	kq := base + "pii-put-public"
	e.wantProblem(t, "PUT public pii under a caller key",
		e.putWith(t, kq, "text/plain", "pii", map[string]string{"Rumbu-Classification": "pii", "Rumbu-Visibility": "public"}),
		http.StatusConflict, "public_pii_needs_opaque_key")
	e.wantPublic404(t, "after the refused PUT", kq)

	// Case 3, generated keys: a PNG is inline, an SVG is an attachment, both
	// hardened and no-store.
	for _, c := range []struct{ name, contentType, disposition string }{
		{"PNG", "image/png", "inline"},
		{"SVG", "image/svg+xml", "attachment"},
	} {
		r := e.call(t, http.MethodPost, e.objects()+"?prefix="+url.QueryEscape(base+"gen/"),
			map[string]string{"Content-Type": c.contentType, "Rumbu-Classification": "pii"}, []byte("not really "+c.name))
		e.want(t, c.name+" create", r, http.StatusCreated)
		gen := decode[objectInfo](t, r).Key
		sweep(t, e.target, gen)
		e.want(t, c.name+" flip", e.patchAccess(t, gen, map[string]string{"visibility": "public"}), http.StatusOK)
		e.wantAccess(t, c.name+" after the flip", gen, "public", "pii", "object")
		pg := e.pub(t, gen, nil)
		if pg.status != http.StatusOK {
			t.Errorf("%s: public GET status %d, want 200", c.name, pg.status)
			continue
		}
		if got := pg.header.Get("Content-Disposition"); got != c.disposition {
			t.Errorf("%s: Content-Disposition = %q, want %q", c.name, got, c.disposition)
		}
		for n, want := range map[string]string{
			"X-Robots-Tag":    "noindex, nofollow",
			"Referrer-Policy": "no-referrer",
			"Cache-Control":   "no-store",
		} {
			if got := pg.header.Get(n); got != want {
				t.Errorf("%s: %s = %q, want %q", c.name, n, got, want)
			}
		}
	}

	// Case 4: sensitive is never public, on a write or on a flip.
	ks := base + "sensitive"
	e.want(t, "PUT with class sensitive", e.putWith(t, ks, "text/plain", "s", map[string]string{"Rumbu-Classification": "sensitive"}), http.StatusCreated)
	e.wantProblem(t, "flip of sensitive", e.patchAccess(t, ks, map[string]string{"visibility": "public"}), http.StatusConflict, "sensitive_cannot_be_public")
	e.wantPublic404(t, "sensitive after the refused flip", ks)
	kt := base + "sensitive-put"
	e.wantProblem(t, "PUT public sensitive",
		e.putWith(t, kt, "text/plain", "s", map[string]string{"Rumbu-Classification": "sensitive", "Rumbu-Visibility": "public"}),
		http.StatusConflict, "sensitive_cannot_be_public")
	e.wantPublic404(t, "sensitive after the refused PUT", kt)
}

// httpPubCopy is ADR 0001's zero-rules case 5: copy and move carry an explicit
// class (a rule's included) and never lower one; a derived class is recomputed
// at the destination.
func httpPubCopy(t *testing.T, e *httpEnv) {
	needs(t, e.target, "copy_replace_metadata")
	base := testKey(t, "pubcopy-"+newUUID(t)+"/")
	put := func(k, class string) {
		t.Helper()
		var hdr map[string]string
		if class != "" {
			hdr = map[string]string{"Rumbu-Classification": class}
		}
		e.want(t, "PUT", e.putWith(t, k, "text/plain", "x", hdr), http.StatusCreated)
	}
	cp := func(what, src, dst string) {
		t.Helper()
		sweep(t, e.target, dst)
		e.want(t, what, e.copyOrMove(t, "copy", src, dst), http.StatusCreated)
	}

	// An explicit class is carried.
	put(base+"internal-src", "internal")
	cp("copy of an explicit class", base+"internal-src", base+"internal-dst")
	e.wantAccess(t, "copied explicit internal", base+"internal-dst", "private", "internal", "object")

	// A derived class is recomputed: the destination is derived again, and
	// public it is class none, as the source would be.
	put(base+"derived-src", "")
	cp("copy of a derived class", base+"derived-src", base+"derived-dst")
	e.wantAccess(t, "copied derived", base+"derived-dst", "private", "pii", "default")
	e.want(t, "flip of the copy", e.patchAccess(t, base+"derived-dst", map[string]string{"visibility": "public"}), http.StatusOK)
	e.wantAccess(t, "flipped copy", base+"derived-dst", "public", "none", "default")
	e.wantAccess(t, "source after the copy", base+"derived-src", "private", "pii", "default")

	// A copy never lowers the destination's explicit class, and raises it.
	put(base+"lower-src", "none")
	put(base+"lower-dst", "pii")
	cp("copy of none onto pii", base+"lower-src", base+"lower-dst")
	e.wantAccess(t, "pii destination under a none copy", base+"lower-dst", "private", "pii", "object")
	put(base+"raise-src", "pii")
	put(base+"raise-dst", "none")
	cp("copy of pii onto none", base+"raise-src", base+"raise-dst")
	e.wantAccess(t, "none destination under a pii copy", base+"raise-dst", "private", "pii", "object")

	// A rule's class travels with the source: an unstamped object under a rule
	// copied out is stamped pii at the destination, and it is a caller key.
	ruled := testKey(t, "pubrule/"+newUUID(t))
	e.sdkPut(t, ruled, "text/plain", nil, "ruled")
	e.wantAccess(t, "ruled source", ruled, "private", "pii", "rule")
	cp("copy of a ruled object", ruled, base+"ruled-dst")
	e.wantAccess(t, "ruled copy", base+"ruled-dst", "private", "pii", "object")
	e.wantProblem(t, "flip of the ruled copy", e.patchAccess(t, base+"ruled-dst", map[string]string{"visibility": "public"}),
		http.StatusConflict, "public_pii_needs_opaque_key")

	// The reverse: an unstamped object from outside any rule, copied into a rule
	// subtree, takes the destination's rule class. The source reads "object", not
	// "rule", because the copy stamped the rule's class at the destination (an
	// unstamped destination would read "rule").
	plain := base + "into-rule-src"
	e.sdkPut(t, plain, "text/plain", nil, "plain")
	e.wantAccess(t, "unruled source", plain, "private", "pii", "default")
	intoRule := testKey(t, "pubrule/"+newUUID(t))
	cp("copy into a rule subtree", plain, intoRule)
	e.wantAccess(t, "copy into a rule subtree", intoRule, "private", "pii", "object")

	// A move carries it too, and the source is gone.
	put(base+"move-src", "pii")
	sweep(t, e.target, base+"move-dst")
	e.want(t, "move", e.copyOrMove(t, "move", base+"move-src", base+"move-dst"), http.StatusOK)
	e.wantAccess(t, "moved explicit pii", base+"move-dst", "private", "pii", "object")
	e.want(t, "GET of the moved source", e.call(t, http.MethodGet, e.objectPath(base+"move-src"), nil, nil), http.StatusNotFound)
}

// httpZero1 is ADR 0001's zero-rules case 1: no provider-presigned GET exists,
// a private read is audited as class pii, and the key is hashed in the logs.
func httpZero1(t *testing.T, e *httpEnv) {
	name := "zero1-" + newUUID(t)
	k := testKey(t, name)
	r := e.callRaw(t, http.MethodPost, "/v1/stores/"+e.target+"/presign/get", jsonHdr, e.jsonBody(t, map[string]string{"key": k}))
	if r.status != http.StatusNotFound {
		t.Errorf("POST presign/get: status %d, want 404 (the route does not exist)", r.status)
	}

	e.put(t, k, "text/plain", "private read")
	e.getBody(t, k)
	ref := e.srv.logRef(e.target, k)
	var line map[string]any
	found := waitFor(func() bool {
		for _, m := range e.srv.stdout.jsonLines() {
			if m["event"] == "object.read" && m["key_hmac"] == ref {
				line = m
				return true
			}
		}
		return false
	})
	if !found {
		t.Fatalf("no object.read audit line carries the key's hash")
	}
	if line["class"] != "pii" || line["outcome"] != "allow" {
		t.Errorf("the object.read line has class %v and outcome %v, want pii and allow", line["class"], line["outcome"])
	}
	// End on an audited delete, so every earlier line has landed before the check.
	e.want(t, "DELETE", e.call(t, http.MethodDelete, e.objectPath(k), nil, nil), http.StatusNoContent)
	if !waitFor(func() bool { return e.auditSeen("object.delete", ref) }) {
		t.Fatalf("no object.delete audit line carries the key's hash")
	}
	for stream, c := range map[string]*capture{"stdout": e.srv.stdout, "stderr": e.srv.stderr} {
		if c.contains(name) {
			t.Errorf("the key's name is in the server's %s", stream)
		}
	}
}

// callRaw is call without the contract check, for a route the contract lists
// but this build does not serve.
func (e *httpEnv) callRaw(t *testing.T, method, target string, hdr map[string]string, body []byte) apiResp {
	t.Helper()
	req, err := http.NewRequest(method, e.srv.base+target, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+e.srv.fullKey)
	for n, v := range hdr {
		req.Header.Set(n, v)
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
	return apiResp{resp.StatusCode, resp.Header, data}
}

// httpFlipKeep is ADR 0009 verification 6: a visibility flip on an object
// written with the SDK keeps the foreign metadata, the six content headers
// and rumbu-id, rumbu-key and rumbu-v.
func httpFlipKeep(t *testing.T, e *httpEnv) {
	needs(t, e.target, "server_side_copy")
	k := testKey(t, "flipkeep-"+newUUID(t))
	sweep(t, e.target, k)
	id := newV7()
	meta := map[string]string{
		"compat-foreign":   "kept-value",
		"rumbu-id":         id,
		"rumbu-key":        "generated",
		"rumbu-v":          "1",
		"rumbu-visibility": "private",
	}
	if err := rawPut(opCtx(t), e.sdk, e.bucket, k, fullHeaders, meta, "flip keep"); err != nil {
		t.Fatalf("SDK put: %v", errKind(err))
	}
	d := newDriver(t, e.target)
	before, err := d.Head(opCtx(t), mustKey(t, k), backend.Conditions{})
	if err != nil {
		t.Fatalf("Head: %v", err)
	}
	e.want(t, "flip", e.patchAccess(t, k, map[string]string{"visibility": "public"}), http.StatusOK)
	after, err := d.Head(opCtx(t), mustKey(t, k), backend.Conditions{})
	if err != nil {
		t.Fatalf("Head after the flip: %v", err)
	}
	if before.Headers() != after.Headers() {
		t.Errorf("the six content headers changed by the flip")
	}
	if after.ContentType != fullHeaders.contentType {
		t.Errorf("the content type is not the one written")
	}
	if got := backend.Foreign(after.Metadata)["compat-foreign"]; got != "kept-value" {
		t.Errorf("the foreign metadata was not kept")
	}
	for name, want := range map[string]string{"rumbu-id": id, "rumbu-key": "generated", "rumbu-v": "1", "rumbu-visibility": "public"} {
		if got := after.Metadata[name]; got != want {
			t.Errorf("%s after the flip = %q, want %q", name, got, want)
		}
	}
}

// httpListAccess: include=access gives every file its access state, walks
// across pages, and gives a folder no access member.
func httpListAccess(t *testing.T, e *httpEnv) {
	needs(t, e.target, "server_side_copy")
	needs(t, e.target, "copy_replace_metadata")
	base := testKey(t, "lacc/"+newUUID(t)+"/")
	e.put(t, base+"plain", "text/plain", "p")
	e.want(t, "PUT", e.putWith(t, base+"internal", "text/plain", "i", map[string]string{"Rumbu-Classification": "internal"}), http.StatusCreated)
	e.put(t, base+"flipped", "text/plain", "f")
	e.want(t, "flip", e.patchAccess(t, base+"flipped", map[string]string{"visibility": "public"}), http.StatusOK)
	e.sdkPut(t, base+"ruled/x", "text/plain", nil, "r")
	e.sdkPut(t, base+"sdk-public", "text/plain", map[string]string{"rumbu-visibility": "public", "rumbu-v": "1"}, "s")
	e.sdkPut(t, base+"sdk-wrong-case", "text/plain", map[string]string{"rumbu-visibility": "Public", "rumbu-v": "1"}, "w")
	want := map[string]accessInfo{
		base + "plain":          {"private", "pii", "default"},
		base + "internal":       {"private", "internal", "object"},
		base + "flipped":        {"public", "none", "default"},
		base + "ruled/x":        {"private", "pii", "rule"},
		base + "sdk-public":     {"public", "none", "default"},
		base + "sdk-wrong-case": {"private", "pii", "default"},
	}

	type entry struct {
		Kind   string      `json:"kind"`
		Key    string      `json:"key"`
		Access *accessInfo `json:"access"`
	}
	walk := func(query string, limit int) (entries []entry, pages int) {
		cursor := ""
		for range 50 {
			target := e.objects() + "?include=access&limit=" + strconv.Itoa(limit) + "&prefix=" + url.QueryEscape(base) + query
			if cursor != "" {
				target += "&cursor=" + url.QueryEscape(cursor)
			}
			r := e.call(t, http.MethodGet, target, nil, nil)
			e.want(t, "list", r, http.StatusOK)
			page := decode[struct {
				Entries    []entry `json:"entries"`
				NextCursor string  `json:"next_cursor"`
			}](t, r)
			pages++
			entries = append(entries, page.Entries...)
			if cursor = page.NextCursor; cursor == "" {
				return entries, pages
			}
		}
		t.Fatalf("the walk did not end")
		return nil, 0
	}

	flat, pages := walk("", 2)
	if pages < 3 {
		t.Errorf("%d files at limit 2 came in %d pages", len(want), pages)
	}
	seen := map[string]int{}
	for _, en := range flat {
		seen[en.Key]++
		exp, ok := want[en.Key]
		switch {
		case !ok:
			t.Errorf("an entry the case did not write")
		case en.Access == nil:
			t.Errorf("%s: a file has no access member", strings.TrimPrefix(en.Key, base))
		case *en.Access != exp:
			t.Errorf("%s: access = %+v, want %+v", strings.TrimPrefix(en.Key, base), *en.Access, exp)
		}
	}
	for k := range want {
		if seen[k] != 1 {
			t.Errorf("%s was listed %d times, want 1", strings.TrimPrefix(k, base), seen[k])
		}
	}

	folded, _ := walk("&delimiter=%2F", 100)
	var folders, files int
	for _, en := range folded {
		switch en.Kind {
		case "folder":
			folders++
			if en.Access != nil {
				t.Errorf("a folder has an access member")
			}
		case "file":
			files++
			if en.Access == nil {
				t.Errorf("%s: a file has no access member", strings.TrimPrefix(en.Key, base))
			}
		}
	}
	if files != 5 {
		t.Errorf("the folder view has %d files, want 5", files)
	}
	if folders != 1 {
		t.Errorf("the folder view has %d folders, want 1", folders)
	}
}

// dropKeyFields removes the members of a response that carry a key by design:
// key, source_key, destination_key and the batch-delete list of deleted keys,
// wherever they sit.
func dropKeyFields(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for _, n := range []string{"key", "source_key", "destination_key", "deleted"} {
			delete(x, n)
		}
		for n, c := range x {
			x[n] = dropKeyFields(c)
		}
	case []any:
		for i, c := range x {
			x[i] = dropKeyFields(c)
		}
	}
	return v
}

// auditSeen reports whether the server's stdout holds an audit line of the
// event for the key hash ref.
func (e *httpEnv) auditSeen(event, ref string) bool {
	for _, m := range e.srv.stdout.jsonLines() {
		if m["event"] == event && m["key_hmac"] == ref {
			return true
		}
	}
	return false
}

// httpCanary is the exit gate's last clause: a key that carries a canary goes
// through every route, and the canary appears in no log or audit line (the
// server's captured output) and in no response, apart from the places that
// return a key by design: the 201 of a write, the result of a copy or move,
// the listing and the batch-delete result. Their headers are checked for it,
// and so is the rest of each such body once its key members are dropped.
func httpCanary(t *testing.T, e *httpEnv) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("random: %v", err)
	}
	canary := "cnry" + hex.EncodeToString(raw)
	dir := testKey(t, "canary/"+canary+"/")
	k := dir + "kyc-" + canary + "@example.com.pdf"
	kCopy, kMove, kPub, kNever := dir+"copy.pdf", dir+"moved.pdf", dir+"pub-"+canary+".txt", dir+"never-"+canary
	sweep(t, e.target, k, kCopy, kMove, kPub)

	type seen struct {
		what      string
		r         apiResp
		byDesign  bool // the body carries a key on purpose
		isContent bool // the body is object content
	}
	var all []seen
	add := func(what string, r apiResp, byDesign, isContent bool) apiResp {
		all = append(all, seen{what, r, byDesign, isContent})
		return r
	}
	obj := e.objectPath(k)

	add("GET before the write", e.call(t, http.MethodGet, obj, nil, nil), false, false)
	add("PUT", e.call(t, http.MethodPut, obj, map[string]string{"Content-Type": "text/plain"}, []byte("canary body")), true, false)
	add("GET", e.call(t, http.MethodGet, obj, nil, nil), false, true)
	add("HEAD", e.call(t, http.MethodHead, obj, nil, nil), false, false)
	add("GET If-Match", e.call(t, http.MethodGet, obj, map[string]string{"If-Match": `"nope"`}, nil), false, false)
	add("PUT public pii", e.call(t, http.MethodPut, obj,
		map[string]string{"Content-Type": "text/plain", "Rumbu-Classification": "pii", "Rumbu-Visibility": "public"}, []byte("x")), false, false)
	add("PATCH public pii", e.patchAccess(t, k, map[string]string{"visibility": "public", "classification": "pii"}), false, false)
	add("access GET", e.call(t, http.MethodGet, e.accessPath(k), nil, nil), false, false)
	add("GET on an unknown store", e.call(t, http.MethodGet, "/v1/stores/nostore/objects/"+url.PathEscape(k), nil, nil), false, false)
	add("GET with a bad key", e.callAs(t, "rbk_notakey", http.MethodGet, obj, nil, nil), false, false)
	add("presign get", e.callRaw(t, http.MethodPost, "/v1/stores/"+e.target+"/presign/get", jsonHdr, e.jsonBody(t, map[string]string{"key": k})), false, false)
	add("public GET of a private object", e.pub(t, k, nil), false, false)
	add("public ranged GET of a private object", e.pub(t, k, map[string]string{"Range": "bytes=0-0"}), false, false)
	add("list with a bad cursor", e.call(t, http.MethodGet, e.objects()+"?cursor=garbage&prefix="+url.QueryEscape(dir), nil, nil), false, false)

	pr := add("PUT public", e.call(t, http.MethodPut, e.objectPath(kPub),
		map[string]string{"Content-Type": "text/plain", "Rumbu-Visibility": "public"}, []byte("public canary body")), true, false)
	e.want(t, "PUT public", pr, http.StatusCreated)
	pg := add("public GET", e.pub(t, kPub, nil), false, true)
	if pg.status != http.StatusOK {
		t.Errorf("public GET of the public object: status %d, want 200", pg.status)
	}
	add("public ranged GET", e.pub(t, kPub, map[string]string{"Range": "bytes=0-3"}), false, true)
	add("public conditional GET", e.pub(t, kPub, map[string]string{"If-None-Match": pg.header.Get("ETag")}), false, false)
	add("public GET with a failed condition", e.pub(t, kPub, map[string]string{"If-Match": `"nope"`}), false, false)

	add("copy", e.copyOrMove(t, "copy", k, kCopy), true, false)
	add("move", e.copyOrMove(t, "move", kCopy, kMove), true, false)
	add("list", e.call(t, http.MethodGet, e.objects()+"?include=access&prefix="+url.QueryEscape(dir), nil, nil), true, false)
	add("DELETE", e.call(t, http.MethodDelete, obj, nil, nil), false, false)
	add("batch-delete", e.call(t, http.MethodPost, "/v1/stores/"+e.target+"/batch-delete", jsonHdr,
		e.jsonBody(t, map[string][]string{"keys": {kMove, kPub, kNever}})), true, false)
	add("public GET after the delete", e.pub(t, kPub, nil), false, false)
	// The last request is an audited delete: once its line is in the output,
	// every earlier request's lines have landed too.
	kFinal := dir + "final-" + canary
	sweep(t, e.target, kFinal)
	add("final PUT", e.call(t, http.MethodPut, e.objectPath(kFinal), map[string]string{"Content-Type": "text/plain"}, []byte("x")), true, false)
	add("final DELETE", e.call(t, http.MethodDelete, e.objectPath(kFinal), nil, nil), false, false)

	for _, s := range all {
		if !s.byDesign && !s.isContent && strings.Contains(string(s.r.body), canary) {
			t.Errorf("%s: the response body carries the canary", s.what)
		}
		if s.byDesign {
			// Drop the members that hold a key on purpose; the rest must be clean.
			var v any
			if json.Unmarshal(s.r.body, &v) != nil {
				t.Errorf("%s: the response body is not JSON", s.what)
			} else if rest, err := json.Marshal(dropKeyFields(v)); err != nil || strings.Contains(string(rest), canary) {
				t.Errorf("%s: the response body carries the canary outside its key members", s.what)
			}
		}
		for n, vs := range s.r.header {
			if strings.Contains(strings.Join(vs, ","), canary) {
				t.Errorf("%s: the response header %s carries the canary", s.what, n)
			}
		}
	}

	if !waitFor(func() bool { return e.auditSeen("object.delete", e.srv.logRef(e.target, kFinal)) }) {
		t.Fatalf("the server's output never showed the last request's audit line")
	}
	for stream, c := range map[string]*capture{"stdout": e.srv.stdout, "stderr": e.srv.stderr} {
		if c.contains(canary) {
			t.Errorf("the canary is in the server's %s", stream)
		}
	}
}

// pubTiming is PUB-TIMING (U7), an observation: 40 sequential public GETs of a
// private key and 40 of a missing key, the negative cache off. It records the
// median and the 90th percentile of each, in milliseconds, and asserts only
// that every answer was the 404.
func pubTiming(t *testing.T, e *httpEnv) {
	base := testKey(t, "pubtiming-"+newUUID(t)+"/")
	private, missing := base+"private", base+"missing"
	e.put(t, private, "text/plain", "private")

	const n = 40
	measure := func(k string) []float64 {
		ms := make([]float64, 0, n)
		for range n {
			req, err := http.NewRequest(http.MethodGet, e.srv.base+pubPath(e.target, k), nil)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			start := time.Now()
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Fatalf("public GET: transport error")
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			ms = append(ms, float64(time.Since(start))/float64(time.Millisecond))
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("public GET: status %d, want 404", resp.StatusCode)
			}
		}
		sort.Float64s(ms)
		return ms
	}
	median := func(s []float64) float64 { return (s[n/2-1] + s[n/2]) / 2 }
	p90 := func(s []float64) float64 { return s[(n*9+9)/10-1] } // the 36th of 40
	pv, ms := measure(private), measure(missing)
	observe(t, e.target, "PUB-TIMING", "", fmt.Sprintf(
		"n=%d private_median_ms=%.2f private_p90_ms=%.2f missing_median_ms=%.2f missing_p90_ms=%.2f",
		n, median(pv), p90(pv), median(ms), p90(ms)))
}
