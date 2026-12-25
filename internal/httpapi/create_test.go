package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

var generatedKeyRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

const createPath = "/v1/stores/files/objects"

func (hn *harness) create(query, body string, hdr ...string) resp {
	hn.t.Helper()
	return hn.obj(http.MethodPost, createPath+query, []byte(body), hdr...)
}

func mustPrefix(t *testing.T, s string) key.Prefix {
	t.Helper()
	p, err := key.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type formPart struct{ name, filename, ctype, value string }

// formBody builds a multipart body from parts in order.
func formBody(t *testing.T, parts ...formPart) (body, contentType string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		h := textproto.MIMEHeader{}
		disp := fmt.Sprintf(`form-data; name=%q`, p.name)
		if p.filename != "" {
			disp += fmt.Sprintf(`; filename=%q`, p.filename)
		}
		h.Set("Content-Disposition", disp)
		if p.ctype != "" {
			h.Set("Content-Type", p.ctype)
		}
		w, err := mw.CreatePart(h)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(p.value))
	}
	_ = mw.Close()
	return buf.String(), mw.FormDataContentType()
}

func (hn *harness) createdKey(r resp) string {
	hn.t.Helper()
	if r.Status != 201 {
		hn.t.Fatalf("create = %d %s", r.Status, r.Body)
	}
	var info struct {
		Key      string `json:"key"`
		ObjectID string `json:"object_id"`
	}
	if err := json.Unmarshal(r.Body, &info); err != nil {
		hn.t.Fatal(err)
	}
	if info.ObjectID == "" {
		hn.t.Errorf("no object_id in %s", r.Body)
	}
	return info.Key
}

func TestCreateRawGeneratesKey(t *testing.T) {
	hn := newHarness(t)
	hn.audit.Reset()
	r := hn.create("?prefix=avatars/", "pixels", "Content-Type", "image/png")
	k := hn.createdKey(r)
	if !strings.HasPrefix(k, "avatars/") || !generatedKeyRE.MatchString(strings.TrimPrefix(k, "avatars/")) {
		t.Fatalf("key = %q", k)
	}
	data, meta, ok := hn.mem.Object(k)
	if !ok || string(data) != "pixels" || meta["rumbufs-key"] != "generated" {
		t.Errorf("stored = %q %v %v", data, meta, ok)
	}
	if ct := hn.headers(k).ContentType; ct != "image/png" {
		t.Errorf("stored content type = %q", ct)
	}
	if calls := hn.mem.Calls(); len(calls) == 0 || calls[0] == "Head" {
		t.Errorf("a generated key was HEADed before the write: %v", calls)
	}
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectWrite || l["outcome"] != "allow" || l["object_id"] == "" || l["key_hmac"] != hmacOf(t, k) {
		t.Errorf("audit = %v", l)
	}
	hn.wantProblem(hn.create("?prefix=avatars/", "x", "Rumbufs-Visibility", "public"), 403, "scope_missing")
}

func TestCreateForm(t *testing.T) {
	hn := newHarness(t)
	body, ct := formBody(t,
		formPart{name: "classification", value: "none"},
		formPart{name: "file", filename: "résumé.pdf", ctype: "application/pdf", value: "%PDF"})
	k := hn.createdKey(hn.create("?prefix=cv/", body, "Content-Type", ct))
	if _, meta, _ := hn.mem.Object(k); meta["rumbufs-filename"] != "r%C3%A9sum%C3%A9.pdf" || meta["rumbufs-key"] != "generated" {
		t.Errorf("meta = %v", meta)
	}
	g := hn.obj(http.MethodGet, objBase+k, nil)
	if g.Status != 200 || g.Header.Get("Content-Disposition") != "attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf" || g.Header.Get("Content-Type") != "application/pdf" {
		t.Errorf("GET = %d %v", g.Status, g.Header)
	}
	h := hn.obj(http.MethodHead, objBase+k, nil)
	if h.Header.Get("Content-Disposition") != "attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf" {
		t.Errorf("HEAD disposition = %q", h.Header.Get("Content-Disposition"))
	}

	body, ct = formBody(t, formPart{name: "file", filename: "résumé.pdf", ctype: "application/pdf", value: "%PDF"})
	k = hn.createdKey(hn.create("", body, "Content-Type", ct))
	if _, meta, _ := hn.mem.Object(k); meta["rumbufs-filename"] != "" {
		t.Errorf("a pii object kept its filename: %v", meta)
	}
	if g := hn.obj(http.MethodGet, objBase+k, nil); g.Header.Get("Content-Disposition") != "attachment" {
		t.Errorf("disposition = %q", g.Header.Get("Content-Disposition"))
	}
}

func TestCreateFormErrors(t *testing.T) {
	hn := newHarness(t)
	file := formPart{name: "file", filename: "a.bin", value: strings.Repeat("a", 1000)}
	after, afterCT := formBody(t, file, formPart{name: "classification", value: "none"})
	two, twoCT := formBody(t, file, formPart{name: "file", filename: "b.bin", value: "b"})
	big, bigCT := formBody(t, formPart{name: "note", value: strings.Repeat("n", 64<<10+1)}, file)
	none, noneCT := formBody(t, formPart{name: "classification", value: "none"})
	ok, okCT := formBody(t, file)
	cases := []struct {
		name, body, ctype string
		hdr               []string
		status            int
		code              string
	}{
		{"field after file", after, afterCT, nil, 400, "form_field_after_file"},
		{"second file", two, twoCT, nil, 400, "multiple_files"},
		{"fields too large", big, bigCT, nil, 413, "payload_too_large"},
		{"no file", none, noneCT, nil, 400, "invalid_request"},
		{"visibility header", ok, okCT, []string{"Rumbufs-Visibility", "private"}, 400, "invalid_request"},
		{"classification header", ok, okCT, []string{"Rumbufs-Classification", "none"}, 400, "invalid_request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hn.audit.Reset()
			hn.wantProblem(hn.create("?prefix=f/", tc.body, append([]string{"Content-Type", tc.ctype}, tc.hdr...)...), tc.status, tc.code)
			if n := hn.mem.OpenUploads(); n != 0 {
				t.Errorf("open uploads = %d", n)
			}
			l, err := hn.mem.List(context.Background(), backend.ListOptions{Prefix: mustPrefix(t, "f/")})
			if err != nil || len(l.Objects) != 0 {
				t.Errorf("objects = %v %v", l.Objects, err)
			}
		})
	}
}

func TestCreateFormFieldPhaseTimeout408(t *testing.T) {
	hn := newHarness(t)
	hn.limits.PartReadTimeout = 200 * time.Millisecond
	hn.rebuild()
	srv := liveServer(t, hn)
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	// The first field never ends: the connection then goes quiet.
	partial := "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nabc"
	head := "POST " + createPath + " HTTP/1.1\r\nHost: x\r\nAuthorization: " + hn.bearer() +
		"\r\nContent-Type: multipart/form-data; boundary=b\r\nTransfer-Encoding: chunked\r\n\r\n"
	chunk := fmt.Sprintf("%x\r\n%s\r\n", len(partial), partial)
	if _, err := c.Write([]byte(head + chunk)); err != nil {
		t.Fatal(err)
	}
	rs, body := readRaw(t, c, http.MethodPost)
	if rs.StatusCode != 408 || !strings.Contains(string(body), `"code":"client_timeout"`) {
		t.Fatalf("got %d %s", rs.StatusCode, body)
	}
	if !rs.Close && rs.Header.Get("Connection") != "close" {
		t.Errorf("Connection = %q", rs.Header.Get("Connection"))
	}
	if n := hn.mem.OpenUploads(); n != 0 {
		t.Errorf("open uploads = %d", n)
	}
}

func TestCreatePrefixChecks(t *testing.T) {
	hn := newHarness(t)
	hn.audit.Reset()
	hn.wantProblem(hn.create("?prefix=.rumbufs/", "x"), 403, "reserved_prefix")
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventPolicyDeny || l["reason"] != "reserved_prefix" {
		t.Errorf("audit = %v", l)
	}

	docs := hn.addKey([]auth.Scope{auth.ObjectsWrite}, "docs/")
	hn.audit.Reset()
	hn.wantProblem(hn.create("?prefix=other/", "x", "Authorization", docs), 403, "prefix_not_allowed")
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventPolicyDeny || l["reason"] != "prefix_not_allowed" {
		t.Errorf("audit = %v", l)
	}
	if r := hn.create("?prefix=docs/", "x", "Authorization", docs); r.Status != 201 {
		t.Errorf("an allowed prefix = %d %s", r.Status, r.Body)
	}

	hn.wantProblem(hn.create("?prefix="+strings.Repeat("a", 989), "x"), 400, "invalid_key")
	hn.wantProblem(hn.create("?prefix=a%00b/", "x"), 400, "invalid_key")
	if r := hn.create("?prefix="+strings.Repeat("a", 988), "x"); r.Status != 201 {
		t.Errorf("the longest prefix = %d %s", r.Status, r.Body)
	}

	k := hn.createdKey(hn.create("", "root"))
	if !generatedKeyRE.MatchString(k) {
		t.Errorf("root key = %q", k)
	}
}

func TestCreateNeedsWriteScope(t *testing.T) {
	hn := newHarness(t)
	ro := hn.addKey([]auth.Scope{auth.ObjectsRead})
	hn.wantProblem(hn.create("", "x", "Authorization", ro), 403, "scope_missing")
}

func TestCreateIdempotencyKeyIgnored(t *testing.T) {
	hn := newHarness(t)
	a := hn.createdKey(hn.create("", "x", "Idempotency-Key", "k-1"))
	b := hn.createdKey(hn.create("", "x", "Idempotency-Key", "k-1"))
	if a == b {
		t.Error("a repeated Idempotency-Key returned the same key")
	}
}

func TestCreateLogsCarryNoKeyOrFilename(t *testing.T) {
	hn := newHarness(t)
	body, ct := formBody(t, formPart{name: "classification", value: "none"}, formPart{name: "file", filename: "secret-name.pdf", value: "x"})
	hn.logs.Reset()
	hn.audit.Reset()
	r := hn.create("?prefix=secret/", body, "Content-Type", ct)
	if r.Status != 201 {
		t.Fatal(r.Status, string(r.Body))
	}
	hn.create("?prefix=secret/", "x", "Rumbufs-Visibility", "public")
	for _, s := range []string{hn.logs.String(), hn.audit.String()} {
		if strings.Contains(s, "secret/") || strings.Contains(s, "secret-name") {
			t.Errorf("a raw prefix or filename leaked:\n%s", s)
		}
	}
}
