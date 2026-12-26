package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/token"
	"github.com/oluwatobiiloba/rumbu/internal/transfer"
)

const mib = 1 << 20

// twoParts is a file of two parts: 8 MiB and 4 bytes.
var twoParts = strings.Repeat("0123456789abcdef", 8*mib/16) + "tail"

type started struct {
	Token     string    `json:"upload_token"`
	PartSize  int64     `json:"part_size"`
	ExpiresAt time.Time `json:"expires_at"`
}

func multiBody(k string, size int64, members ...string) string {
	return directBody(k, append([]string{fmt.Sprintf(`"size":%d`, size)}, members...)...)
}

// start mints a multipart upload.
func (hn *harness) start(k string, size int64, members ...string) started {
	hn.t.Helper()
	r := hn.post("multipart", multiBody(k, size, members...))
	var m started
	if err := json.Unmarshal(r.Body, &m); r.Status != 201 || err != nil {
		hn.t.Fatalf("create = %d %s", r.Status, r.Body)
	}
	return m
}

func (hn *harness) step(method string, m started, path, body string) resp {
	hn.t.Helper()
	var b []byte
	hdr := []string{"Authorization", "-"}
	if body != "" {
		b, hdr = []byte(body), append(hdr, "Content-Type", "application/json")
	}
	return hn.obj(method, "/v1/u/"+m.Token+path, b, hdr...)
}

func (hn *harness) askParts(m started, body string) resp {
	hn.t.Helper()
	return hn.step(http.MethodPost, m, "/parts", body)
}

func (hn *harness) partURL(m started, n int) partURL {
	hn.t.Helper()
	r := hn.askParts(m, fmt.Sprintf(`{"part_numbers":[%d]}`, n))
	var out struct{ Parts []partURL }
	if err := json.Unmarshal(r.Body, &out); r.Status != 200 || err != nil || len(out.Parts) != 1 || int(out.Parts[0].PartNumber) != n {
		hn.t.Fatalf("part URL = %d %s", r.Status, r.Body)
	}
	return out.Parts[0]
}

// sendPart stores one part and returns its ETag.
func (hn *harness) sendPart(m started, n int, body string) string {
	hn.t.Helper()
	p := hn.partURL(m, n)
	h := http.Header{}
	for name, v := range p.Headers {
		h.Set(name, v)
	}
	r := toStore(hn.t, http.MethodPut, p.URL, h, body)
	if r.Status != 200 || r.Header.Get("ETag") == "" {
		hn.t.Fatalf("part %d = %d", n, r.Status)
	}
	return r.Header.Get("ETag")
}

// sent mints an upload for body and stores its parts.
func (hn *harness) sent(k, body string, members ...string) (started, []string) {
	hn.t.Helper()
	m := hn.start(k, int64(len(body)), members...)
	var etags []string
	for n := 1; len(body) > 0; n++ {
		part := body[:min(len(body), int(m.PartSize))]
		body = body[len(part):]
		etags = append(etags, hn.sendPart(m, n, part))
	}
	return m, etags
}

func partList(etags ...string) string {
	type part struct {
		N int    `json:"part_number"`
		E string `json:"etag"`
	}
	parts := []part{}
	for i, e := range etags {
		parts = append(parts, part{i + 1, e})
	}
	b, _ := json.Marshal(map[string]any{"parts": parts})
	return string(b)
}

func (hn *harness) join(m started, etags ...string) resp {
	hn.t.Helper()
	return hn.step(http.MethodPost, m, "/complete", partList(etags...))
}

// open returns how many multipart uploads the store holds open.
func (hn *harness) open() int {
	hn.t.Helper()
	page, err := hn.mem.ListMultipartUploads(context.Background(), backend.ListUploadsOptions{})
	if err != nil {
		hn.t.Fatal(err)
	}
	return len(page.Uploads)
}

func (hn *harness) wantOpen(n int) {
	hn.t.Helper()
	if got := hn.open(); got != n {
		hn.t.Errorf("%d open uploads, want %d", got, n)
	}
}

func TestCreateMultipart(t *testing.T) {
	hn := directHarness(t)
	hn.audit.Reset()
	before := time.Now().Truncate(time.Second)
	r := hn.post("multipart", multiBody("v/a.mp4", 20*mib, `"content_type":"video/MP4"`, `"visibility":"public"`, `"classification":"internal"`,
		`"max_bytes":30000000`, `"types":["video/*"]`, `"ttl_seconds":3600`, `"bound_meta":"case 7"`))
	if r.Status != 201 || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("create = %d %v %s", r.Status, r.Header, r.Body)
	}
	var m started
	if err := json.Unmarshal(r.Body, &m); err != nil {
		t.Fatal(err)
	}
	if left := m.ExpiresAt.Sub(before); m.PartSize != 8*mib || left < time.Hour || left > time.Hour+5*time.Second {
		t.Errorf("part size %d, expires after %v", m.PartSize, left)
	}
	c := hn.claims(m.Token)
	if c.Mode != token.Direct || c.Store != "files" || c.Key != mustKey(t, "v/a.mp4") || c.Class != backend.ClassInternal || c.Visibility != backend.Public ||
		!c.SizeSet || c.Size != 20*mib || c.MaxBytes != 30000000 || fmt.Sprint(c.Types) != "[video/mp4]" || c.BoundMeta != "case 7" || c.UploadID == "" ||
		c.ObjectID == "" || c.Lifetime() != time.Hour {
		t.Errorf("claims = %+v", c)
	}
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventTokenMint || l["outcome"] != "allow" || l["object_id"] != c.ObjectID ||
		l["key_hmac"] != hmacOf(t, "v/a.mp4") || l["class"] != "internal" || l["visibility"] != "public" {
		t.Errorf("audit = %v", l)
	}
	hn.wantOpen(1)
	hn.wantGone("v/a.mp4")
	if c := hn.claims(hn.start("b", 5).Token); c.MaxBytes != transfer.MaxDirectMultipart || c.Types != nil || c.Lifetime() != 15*time.Minute {
		t.Errorf("bare claims = %+v", c)
	}
}

func TestCreateMultipartSizes(t *testing.T) {
	hn := directHarness(t)
	for size, part := range map[int64]int64{1: 8 * mib, 80_000 * mib: 8 * mib, 80_000*mib + 1: 9 * mib, transfer.MaxDirectMultipart: 525 * mib} {
		if got := hn.start("a", size).PartSize; got != part {
			t.Errorf("%d bytes: part size %d, want %d", size, got, part)
		}
	}
	hn.start("a", transfer.MaxDirectPut, `"visibility":"public"`)
	n := hn.open()
	for _, tc := range []struct {
		size   int64
		member string
		status int
		code   string
	}{
		{transfer.MaxDirectMultipart + 1, `"visibility":"private"`, 413, "payload_too_large"},
		{transfer.MaxDirectPut + 1, `"visibility":"public"`, 501, "requires_index"},
	} {
		hn.audit.Reset()
		before := len(hn.mem.Calls())
		hn.wantProblem(hn.post("multipart", multiBody("a", tc.size, tc.member)), tc.status, tc.code)
		hn.wantNoCalls(before)
		if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventTokenMint || l["outcome"] != "error" || l["reason"] != tc.code {
			t.Errorf("audit = %v", l)
		}
	}
	hn.wantOpen(n)
}

func TestCreateMultipartRefusals(t *testing.T) {
	hn := directHarness(t)
	hn.setRules(
		access.Rule{Match: "small/**", MaxBytes: 100, AllowedTypes: []string{"image/*"}},
		access.Rule{Match: "secret/**", Class: backend.ClassSensitive},
	)
	readOnly := hn.addKey([]auth.Scope{auth.ObjectsRead})
	png := `"content_type":"image/png"`
	for _, tc := range []struct {
		name, body, authz string
		status            int
		code              string
		deny              bool
	}{
		{"scope", multiBody("a", 5), readOnly, 403, "scope_missing", true},
		{"no size", `{"key":"a"}`, "", 400, "invalid_request", false},
		{"size 0", multiBody("a", 0), "", 400, "invalid_request", false},
		{"no key", `{"size":5}`, "", 400, "invalid_key", false},
		{"a name that XML cannot carry", multiBody("a\ufffe", 5), "", 400, "invalid_key", false},
		{"max_bytes below size", multiBody("a", 5, `"max_bytes":4`), "", 400, "invalid_request", false},
		{"empty types", multiBody("a", 5, `"types":[]`), "", 400, "invalid_request", false},
		{"bad type", multiBody("a", 5, `"types":["PNG"]`), "", 400, "invalid_request", false},
		{"one bad type", multiBody("a", 5, png, `"types":["image/png","PNG"]`), "", 400, "invalid_request", false},
		{"type not in types", multiBody("a", 5, `"types":["image/png"]`), "", 400, "invalid_request", false},
		{"unknown member", multiBody("a", 5, `"part_size":5`), "", 400, "invalid_request", false},
		{"size over the rule", multiBody("small/a", 101, png), "", 413, "payload_too_large", true},
		{"max_bytes over the rule", multiBody("small/a", 5, png, `"max_bytes":101`), "", 413, "payload_too_large", true},
		{"types over the rule", multiBody("small/a", 5, png, `"types":["image/png","text/plain"]`), "", 415, "unsupported_media_type", true},
		{"sensitive", multiBody("secret/a", 5), "", 409, "presign_not_allowed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn.t = t
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			var hdr []string
			if tc.authz != "" {
				hdr = []string{"Authorization", tc.authz}
			}
			hn.wantProblem(hn.post("multipart", tc.body, hdr...), tc.status, tc.code)
			hn.wantNoCalls(before)
			if tc.deny {
				hn.wantDeny(tc.code)
			} else {
				hn.onlyAudit(0)
			}
		})
	}
	hn.t = t
	if c := hn.claims(hn.start("small/a", 5, png, `"max_bytes":50`, `"types":["image/png"]`).Token); c.MaxBytes != 50 || fmt.Sprint(c.Types) != "[image/png]" {
		t.Errorf("claims = %+v", c)
	}
	if c := hn.claims(hn.start("small/a", 5, png).Token); c.MaxBytes != 100 || fmt.Sprint(c.Types) != "[image/png]" {
		t.Errorf("the rules' limits are not in the token: %+v", c)
	}
	hn.wantProblem(hn.obj(http.MethodPost, "/v1/stores/files/multipart", []byte(multiBody("a", 5)), "Content-Type", "text/plain"), 415, "unsupported_media_type")
	hn.put("taken", "x")
	n := hn.open()
	hn.wantProblem(hn.post("multipart", multiBody("taken", 5)), 409, "object_exists")
	hn.wantOpen(n)
	hn.useCaps(func(c *backend.Capabilities) { c.Presign = false })
	hn.wantProblem(hn.post("multipart", multiBody("a", 5)), 501, "capability_not_supported")
}

// storeHook runs a function around some backend calls.
type storeHook struct {
	backend.Backend
	afterHead    func()
	afterGet     func()
	beforeCreate func()
	complete     func(call func() (backend.ObjectInfo, error)) (backend.ObjectInfo, error)
}

func (s *storeHook) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	info, err := s.Backend.Head(ctx, k, c)
	if f := s.afterHead; f != nil {
		s.afterHead = nil
		f()
	}
	return info, err
}

func (s *storeHook) Get(ctx context.Context, k key.Key, o backend.GetOptions) (*backend.Object, error) {
	obj, err := s.Backend.Get(ctx, k, o)
	if f := s.afterGet; f != nil {
		s.afterGet = nil
		f()
	}
	return obj, err
}

func (s *storeHook) CreateMultipart(ctx context.Context, k key.Key, o backend.PutOptions) (string, error) {
	if s.beforeCreate != nil {
		s.beforeCreate()
		if err := ctx.Err(); err != nil { // a real client gives up here; the fake would not.
			return "", err
		}
	}
	return s.Backend.CreateMultipart(ctx, k, o)
}

func (s *storeHook) CompleteMultipart(ctx context.Context, k key.Key, id string, parts []backend.CompletedPart, c backend.WriteCondition) (backend.ObjectInfo, error) {
	call := func() (backend.ObjectInfo, error) { return s.Backend.CompleteMultipart(ctx, k, id, parts, c) }
	if s.complete != nil {
		return s.complete(call)
	}
	return call()
}

func (hn *harness) hookStore(h *storeHook) {
	hn.t.Helper()
	h.Backend = hn.mem
	hn.deps.Stores["files"] = h
	hn.h = New(hn.deps)
}

// TestCreateMultipartLeavesNothing: an upload whose token nobody gets is
// aborted at once.
func TestCreateMultipartLeavesNothing(t *testing.T) {
	hn := directHarness(t)
	hn.wantProblem(hn.post("multipart", multiBody(strings.Repeat("<", 1000), 5, `"bound_meta":"`+strings.Repeat("<", 1024)+`"`)), 400, "invalid_request")
	hn.wantOpen(0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hn.hookStore(&storeHook{beforeCreate: cancel})
	hn.audit.Reset()
	r := httptest.NewRequest(http.MethodPost, "/v1/stores/files/multipart", strings.NewReader(multiBody("a", 5))).WithContext(ctx)
	r.RemoteAddr = "192.0.2.10:4000"
	r.Header.Set("Authorization", hn.bearer())
	r.Header.Set("Content-Type", "application/json")
	rec := serveReq(hn.h, r)
	if n := count(hn.mem.Calls(), "AbortMultipart"); n != 2 || strings.Contains(rec.Body.String(), "v4.local") {
		t.Errorf("%d uploads were aborted, answer %s", n, rec.Body)
	}
	hn.wantOpen(0)
	hn.wantGone499()
	hn.onlyAudit(0)
}

func TestCreateMultipartBackendFailures(t *testing.T) {
	hn := directHarness(t)
	for _, op := range []string{"Head", "CreateMultipart"} {
		hn.audit.Reset()
		hn.mem.Fail(op, &backend.Error{Op: op, Kind: backend.ErrUnavailable, Cause: "x"})
		hn.wantProblem(hn.post("multipart", multiBody("a", 5)), 503, "backend_unavailable")
		if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventTokenMint || l["outcome"] != "error" {
			t.Errorf("%s: audit = %v", op, l)
		}
		hn.mem.Fail(op, nil)
	}
}

func TestPartURLs(t *testing.T) {
	hn := directHarness(t)
	move := hn.fixClock()
	hn.rebuild()
	m := hn.start("a", 20*mib, `"classification":"none"`, `"ttl_seconds":600`)
	hn.audit.Reset()
	before := len(hn.mem.Calls())
	move(100*time.Second + 300*time.Millisecond)
	r := hn.askParts(m, `{"part_numbers":[3,1]}`)
	var out struct{ Parts []partURL }
	if err := json.Unmarshal(r.Body, &out); r.Status != 200 || err != nil || len(out.Parts) != 2 || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("parts = %d %s", r.Status, r.Body)
	}
	for i, n := range []int32{3, 1} {
		if p := out.Parts[i]; p.PartNumber != n || !strings.Contains(p.URL, "X-Amz-Expires=499&") || !strings.Contains(p.URL, fmt.Sprintf("partNumber=%d&", n)) {
			t.Errorf("part %d: number %d, or its URL has another lifetime or part", n, p.PartNumber)
		}
	}
	hn.onlyAudit(0)
	if calls := hn.mem.Calls()[before:]; count(calls, "PresignPart") != 2 || len(calls) != 2 {
		t.Errorf("backend calls = %v", calls)
	}
	numbers := func(n int) string {
		return `{"part_numbers":[` + strings.TrimSuffix(strings.Repeat("1,", n), ",") + `]}`
	}
	if r := hn.askParts(m, numbers(1000)); r.Status != 200 {
		t.Errorf("1,000 parts = %d", r.Status)
	}
	for _, body := range []string{`{}`, `{"part_numbers":[]}`, `{"part_numbers":[0]}`, `{"part_numbers":[4]}`, `{"part_numbers":[1,-1]}`, `{"part_numbers":["1"]}`, `{"part_numbers":[99999999999]}`, numbers(1001)} {
		if r := hn.askParts(m, body); r.Status != 400 || r.problemCode(t) != "invalid_request" {
			t.Errorf("%.40s = %d %s", body, r.Status, r.Body)
		}
	}
	hn.wantProblem(hn.askParts(m, `{"part_numbers":[`+strings.Repeat(" ", 1<<20)+`1]}`), 413, "payload_too_large")
	hn.wantProblem(hn.obj(http.MethodPost, "/v1/u/"+m.Token+"/parts", []byte(numbers(1)), "Authorization", "-", "Content-Type", "text/plain"), 415, "unsupported_media_type")
	hn.mem.Fail("PresignPart", &backend.Error{Op: "PresignPart", Kind: backend.ErrUnavailable, Cause: "x"})
	hn.wantProblem(hn.askParts(m, numbers(1)), 503, "backend_unavailable")
	hn.mem.Fail("PresignPart", nil)

	// In the last second no URL could be as short-lived as the token.
	move(499*time.Second + 200*time.Millisecond)
	hn.audit.Reset()
	hn.wantProblem(hn.askParts(m, numbers(1)), 401, "token_expired")
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventAuthFail || l["reason"] != "token_expired" {
		t.Errorf("audit = %v", l)
	}
}

// TestMultipartAfterRuleChange: new URLs need every rule of a mint; complete
// needs the limits; an abort only needs the token.
func TestMultipartAfterRuleChange(t *testing.T) {
	no := false
	for name, tc := range map[string]struct {
		rule            access.Rule
		parts, complete int
	}{
		"nothing new":          {access.Rule{Visibility: visPtr(backend.Private)}, 200, 200},
		"presign_direct false": {access.Rule{PresignDirect: &no}, 401, 200},
		"sensitive":            {access.Rule{Class: backend.ClassSensitive}, 401, 200},
		"size":                 {access.Rule{MaxBytes: 100}, 401, 401},
		"types":                {access.Rule{AllowedTypes: []string{"image/png"}}, 401, 401},
		"ttl":                  {access.Rule{SignedURLMaxTTL: 30 * time.Second}, 401, 401},
	} {
		t.Run(name, func(t *testing.T) {
			hn := directHarness(t)
			m, etags := hn.sent("a/b", "hello", `"ttl_seconds":60`)
			n := hn.start("a/c", 5, `"ttl_seconds":60`)
			tc.rule.Match = "a/**"
			hn.setRules(tc.rule)
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			if r := hn.askParts(m, `{"part_numbers":[1]}`); r.Status != tc.parts {
				t.Errorf("parts = %d %s", r.Status, r.Body)
			}
			if tc.parts == 401 {
				hn.wantNoCalls(before)
				if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventAuthFail || l["reason"] != "token_invalid" {
					t.Errorf("audit = %v", l)
				}
			}
			if r := hn.join(m, etags...); r.Status != tc.complete {
				t.Errorf("complete = %d %s", r.Status, r.Body)
			}
			if r := hn.step(http.MethodDelete, n, "", ""); r.Status != 204 {
				t.Errorf("abort = %d %s", r.Status, r.Body)
			}
		})
	}
	hn := directHarness(t)
	m := hn.start("a", 5)
	caps := hn.mem.Capabilities()
	caps.Presign = false
	hn.deps.Stores["files"] = noPresign{hn.mem, caps}
	hn.h = New(hn.deps)
	hn.wantProblem(hn.askParts(m, `{"part_numbers":[1]}`), 401, "token_invalid")
}

type noPresign struct {
	backend.Backend
	caps backend.Capabilities
}

func (n noPresign) Capabilities() backend.Capabilities { return n.caps }

func TestCompleteMultipart(t *testing.T) {
	for _, visibility := range []string{"private", "public"} {
		t.Run(visibility, func(t *testing.T) {
			hn := directHarness(t)
			m, etags := hn.sent("v/a", twoParts, fmt.Sprintf(`"visibility":%q`, visibility), `"content_type":"text/plain"`, `"bound_meta":"case 7"`)
			hn.wantGone("v/a")
			hn.audit.Reset()
			hn.logs.Reset()
			// In any order, with or without the quotes.
			list := fmt.Sprintf(`{"parts":[{"part_number":2,"etag":%q},{"part_number":1,"etag":%q}]}`, strings.Trim(etags[1], `"`), etags[0])
			r := hn.step(http.MethodPost, m, "/complete", list)
			var out map[string]any
			if err := json.Unmarshal(r.Body, &out); r.Status != 200 || err != nil {
				t.Fatalf("complete = %d %s", r.Status, r.Body)
			}
			c := hn.claims(m.Token)
			if out["key"] != "v/a" || out["size"] != float64(len(twoParts)) || out["object_id"] != c.ObjectID || out["content_type"] != "text/plain" {
				t.Errorf("answer = %s", r.Body)
			}
			if data, meta, ok := hn.mem.Object("v/a"); !ok || string(data) != twoParts || meta["rumbufs-visibility"] != visibility {
				t.Errorf("stored %v, %d bytes, %v", ok, len(data), meta)
			}
			hn.wantOpen(0)
			if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventObjectWrite || l["outcome"] != "allow" || l["object_id"] != c.ObjectID || l["visibility"] != visibility {
				t.Errorf("audit = %v", l)
			}
			if ev := hn.logLines("object.created"); len(ev) != 1 || ev[0]["bound_meta"] != "case 7" || ev[0]["size_bytes"] != float64(len(twoParts)) {
				t.Errorf("object.created = %v", ev)
			}
			before := len(hn.mem.Calls())
			if r := hn.join(m, etags...); r.Status != 200 {
				t.Errorf("a repeat = %d %s", r.Status, r.Body)
			}
			if calls := hn.mem.Calls()[before:]; count(calls, "ListParts") != 0 {
				t.Errorf("a repeat asks for parts that are gone: %v", calls)
			}
			hn.wantOpen(0)
		})
	}
}

// TestCompleteMultipartList: a wrong list is the client's slip. Nothing is
// lost, and the right list still works.
func TestCompleteMultipartList(t *testing.T) {
	hn := directHarness(t)
	hn.tokens.UploadRateLimit.Burst = 100
	hn.rebuild()
	m, e := hn.sent("a", twoParts)
	other := `"00000000000000000000000000000000"`
	hn.audit.Reset()
	for name, tc := range map[string]struct {
		body  string
		calls bool
	}{
		"none":           {`{}`, false},
		"empty":          {`{"parts":[]}`, false},
		"a part missing": {partList(e[0]), false},
		"one too many":   {partList(e[0], e[1], e[1]), false},
		"twice the same": {fmt.Sprintf(`{"parts":[{"part_number":1,"etag":%q},{"part_number":1,"etag":%q}]}`, e[0], e[0]), false},
		"from 0":         {fmt.Sprintf(`{"parts":[{"part_number":0,"etag":%q},{"part_number":1,"etag":%q}]}`, e[0], e[1]), false},
		"wrong etag":     {partList(e[0], other), true},
		"no etag":        {partList(e[0], ""), true},
		"swapped":        {partList(e[1], e[0]), true},
		"unknown member": {`{"parts":[],"size":5}`, false},
	} {
		before := len(hn.mem.Calls())
		r := hn.step(http.MethodPost, m, "/complete", tc.body)
		if r.Status != 400 || r.problemCode(t) != "invalid_request" {
			t.Errorf("%s = %d %s", name, r.Status, r.Body)
		}
		if calls := hn.mem.Calls()[before:]; (len(calls) > 0) != tc.calls || count(calls, "CompleteMultipart")+count(calls, "AbortMultipart") != 0 {
			t.Errorf("%s: backend calls = %v", name, calls)
		}
	}
	hn.onlyAudit(0)
	hn.wantProblem(hn.step(http.MethodPost, m, "/complete", ""), 415, "unsupported_media_type")
	hn.wantProblem(hn.step(http.MethodPost, m, "/complete", `{"parts":[`+strings.Repeat(" ", 1<<20)+`]}`), 413, "payload_too_large")
	hn.wantOpen(1)

	// A part the store never got.
	n := hn.start("b", int64(len(twoParts)))
	first := hn.sendPart(n, 1, "x")
	for _, etag := range []string{other, ""} {
		hn.wantProblem(hn.join(n, first, etag), 400, "invalid_request")
	}
	hn.wantOpen(2)
	if r := hn.join(m, e...); r.Status != 200 {
		t.Errorf("the right list = %d %s", r.Status, r.Body)
	}
}

// TestCompleteMultipartWrongParts: parts of a wrong size never become an
// object, and nothing of them stays.
func TestCompleteMultipartWrongParts(t *testing.T) {
	for _, tc := range []struct {
		name          string
		size          int64
		parts         []string
		member        string
		status        int
		code, event   string
		joined, typed bool
	}{
		{"too short", 5, []string{"1234"}, "", 422, "upload_mismatch", audit.EventObjectWrite, false, false},
		{"too long", 5, []string{"123456"}, "", 422, "upload_mismatch", audit.EventObjectWrite, false, false},
		{"over max_bytes", 5, []string{"123456"}, `"max_bytes":5`, 413, "payload_too_large", audit.EventPolicyDeny, false, false},
		{"right sum, other cut", 8*mib + 4, []string{twoParts[:8*mib-1], "12345"}, "", 422, "upload_mismatch", audit.EventObjectWrite, false, false},
		{"another type", 6, []string{"<html>"}, `"content_type":"image/png","types":["image/png"]`, 415, "unsupported_media_type", audit.EventPolicyDeny, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn := directHarness(t)
			var members []string
			if tc.member != "" {
				members = []string{tc.member}
			}
			m := hn.start("a", tc.size, members...)
			var etags []string
			for i, p := range tc.parts {
				etags = append(etags, hn.sendPart(m, i+1, p))
			}
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			hn.wantProblem(hn.join(m, etags...), tc.status, tc.code)
			if n := count(hn.mem.Calls()[before:], "CompleteMultipart"); (n > 0) != tc.joined {
				t.Errorf("the store joined the parts %d times", n)
			}
			hn.wantGone("a")
			hn.wantOpen(0)
			if l := hn.onlyAudit(1)[0]; l["event"] != tc.event || l["reason"] != tc.code || l["object_id"] != hn.claims(m.Token).ObjectID {
				t.Errorf("audit = %v", l)
			}
			if len(hn.logLines("object.created")) != 0 {
				t.Error("a refused upload was announced")
			}
			hn.wantProblem(hn.join(m, etags...), 404, "not_found")
		})
	}
}

// TestCompleteMultipartForeignObject: RumbuFS joins the parts itself, so it can
// see another writer's object first, on any store.
func TestCompleteMultipartForeignObject(t *testing.T) {
	for _, conditional := range []bool{true, false} {
		hn := directHarness(t)
		hn.useCaps(func(c *backend.Capabilities) { c.ConditionalPut = conditional })
		m, etags := hn.sent("a", "hello", `"visibility":"public"`)
		foreign := func() {
			hn.mem.PutRaw("a", []byte("somebody else's"), (backend.Meta{ID: accID, Class: backend.ClassPII}).Encode())
		}
		foreign()
		hn.audit.Reset()
		r := hn.join(m, etags...)
		hn.wantProblem(r, 422, "upload_mismatch")
		if strings.Contains(string(r.Body), accID) {
			t.Errorf("the answer describes the object: %s", r.Body)
		}
		hn.wantStored("a", "somebody else's", "private")
		hn.wantOpen(0)
		if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventObjectWrite || l["outcome"] != "error" || l["object_id"] != hn.claims(m.Token).ObjectID {
			t.Errorf("audit = %v", l)
		}
		hn.wantProblem(hn.join(m, etags...), 422, "upload_mismatch") // also once the upload is gone.
	}

	// It arrives between the look and the join.
	hn := directHarness(t)
	m, etags := hn.sent("a", "hello")
	hn.hookStore(&storeHook{afterHead: func() { hn.mem.PutRaw("a", []byte("late"), (backend.Meta{ID: accID}).Encode()) }})
	hn.wantProblem(hn.join(m, etags...), 422, "upload_mismatch")
	hn.wantStored("a", "late", "private")
	hn.wantOpen(0)
}

// TestCompleteMultipartLostRace: the store refuses the join for an object that
// is gone a moment later. The upload is still good.
func TestCompleteMultipartLostRace(t *testing.T) {
	hn := directHarness(t)
	m, etags := hn.sent("a", "hello")
	hn.audit.Reset()
	hn.hookStore(&storeHook{complete: func(func() (backend.ObjectInfo, error)) (backend.ObjectInfo, error) {
		return backend.ObjectInfo{}, &backend.Error{Op: "CompleteMultipart", Kind: backend.ErrPreconditionFailed}
	}})
	hn.wantProblem(hn.join(m, etags...), 409, "write_conflict")
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventObjectWrite || l["reason"] != "write_conflict" {
		t.Errorf("audit = %v", l)
	}
	hn.wantOpen(1)
	hn.hookStore(&storeHook{})
	if r := hn.join(m, etags...); r.Status != 200 {
		t.Errorf("a repeat = %d %s", r.Status, r.Body)
	}
}

// TestCompleteMultipartAnswerLost: the parts were joined and RumbuFS did not see
// it. The object at the key tells.
func TestCompleteMultipartAnswerLost(t *testing.T) {
	for _, kind := range []error{backend.ErrNoSuchUpload, backend.ErrPreconditionFailed, backend.ErrUnverified} {
		hn := directHarness(t)
		m, etags := hn.sent("a", "hello", `"visibility":"public"`)
		hn.hookStore(&storeHook{complete: func(call func() (backend.ObjectInfo, error)) (backend.ObjectInfo, error) {
			if _, err := call(); err != nil {
				t.Error(err)
			}
			return backend.ObjectInfo{}, &backend.Error{Op: "CompleteMultipart", Kind: kind}
		}})
		if r := hn.join(m, etags...); r.Status != 200 {
			t.Errorf("%v = %d %s", kind, r.Status, r.Body)
		}
		hn.wantStored("a", "hello", "public")
	}

	// Two calls at once: the other one joins the parts after this one's HEAD.
	hn := directHarness(t)
	m, etags := hn.sent("a", "hello")
	hn.hookStore(&storeHook{afterHead: func() {
		if r := hn.join(m, etags...); r.Status != 200 {
			t.Errorf("the other call = %d %s", r.Status, r.Body)
		}
	}})
	if r := hn.join(m, etags...); r.Status != 200 {
		t.Errorf("this call = %d %s", r.Status, r.Body)
	}

	// The answer was a plain failure, although the store went on.
	hn = directHarness(t)
	m, etags = hn.sent("a", "hello")
	hn.hookStore(&storeHook{complete: func(call func() (backend.ObjectInfo, error)) (backend.ObjectInfo, error) {
		_, _ = call()
		return backend.ObjectInfo{}, &backend.Error{Op: "CompleteMultipart", Kind: backend.ErrUnavailable, Cause: "x"}
	}})
	hn.wantProblem(hn.join(m, etags...), 503, "backend_unavailable")
	if r := hn.join(m, etags...); r.Status != 200 {
		t.Errorf("a repeat = %d %s", r.Status, r.Body)
	}
}

func TestCompleteMultipartBackendFailures(t *testing.T) {
	for op, wrong := range map[string]bool{"Head": false, "ListParts": false, "CompleteMultipart": false, "AbortMultipart": true} {
		hn := directHarness(t)
		size, want := int64(5), 200
		if wrong {
			size, want = 4, 422
		}
		m := hn.start("a", size)
		etag := hn.sendPart(m, 1, "hello")
		hn.audit.Reset()
		hn.mem.Fail(op, &backend.Error{Op: op, Kind: backend.ErrUnavailable, Cause: "x"})
		hn.wantProblem(hn.join(m, etag), 503, "backend_unavailable")
		if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventObjectWrite || l["outcome"] != "error" {
			t.Errorf("%s: audit = %v", op, l)
		}
		hn.wantOpen(1)
		hn.mem.Fail(op, nil)
		if r := hn.join(m, etag); r.Status != want {
			t.Errorf("%s: a repeat = %d %s, want %d", op, r.Status, r.Body, want)
		}
		hn.wantOpen(0)
	}
}

func TestAbortMultipart(t *testing.T) {
	hn := directHarness(t)
	m, etags := hn.sent("a", "hello")
	hn.audit.Reset()
	hn.mem.Fail("AbortMultipart", &backend.Error{Op: "AbortMultipart", Kind: backend.ErrUnavailable, Cause: "x"})
	hn.wantProblem(hn.step(http.MethodDelete, m, "", ""), 503, "backend_unavailable")
	hn.mem.Fail("AbortMultipart", nil)
	if r := hn.step(http.MethodDelete, m, "", ""); r.Status != 204 || len(r.Body) != 0 {
		t.Fatalf("abort = %d %s", r.Status, r.Body)
	}
	hn.wantOpen(0)
	hn.wantProblem(hn.step(http.MethodDelete, m, "", ""), 404, "not_found")
	lines := hn.onlyAudit(2)
	for i, outcome := range []string{"error", "allow"} {
		typ, id := actorOf(lines[i])
		if l := lines[i]; l["event"] != audit.EventUploadAbort || l["outcome"] != outcome || typ != "upload_token" || id != hn.claims(m.Token).ID ||
			l["object_id"] != hn.claims(m.Token).ObjectID || l["key_hmac"] != hmacOf(t, "a") {
			t.Errorf("audit = %v", l)
		}
	}
	hn.wantProblem(hn.join(m, etags...), 404, "not_found")

	done, etags := hn.sent("b", "hello")
	if r := hn.join(done, etags...); r.Status != 200 {
		t.Fatalf("complete = %d %s", r.Status, r.Body)
	}
	hn.wantProblem(hn.step(http.MethodDelete, done, "", ""), 404, "not_found")
	hn.wantStored("b", "hello", "private")
}

func TestMultipartTokenErrors(t *testing.T) {
	hn := directHarness(t)
	move := hn.fixClock()
	hn.rebuild()
	good := hn.start("a", 5, `"ttl_seconds":60`)
	single := started{Token: hn.direct("a", `"ttl_seconds":60`).Token}
	intake := started{Token: strings.TrimPrefix(hn.intakeURL("a/", `"ttl_seconds":60`), "/v1/u/")}
	noSize, _, err := hn.tokens.Ring.MintUpload(token.Upload{
		ID: accID, Store: "files", Mode: token.Direct, Key: mustKey(t, "a"), ObjectID: accID, MaxBytes: 5, UploadID: "u1",
	}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	steps := map[string]func(started) resp{
		"parts":    func(m started) resp { return hn.askParts(m, `{"part_numbers":[1]}`) },
		"complete": func(m started) resp { return hn.join(m, `"x"`) },
		"abort":    func(m started) resp { return hn.step(http.MethodDelete, m, "", "") },
	}
	check := func(name, step string, m started, code string) {
		t.Helper()
		hn.audit.Reset()
		before := len(hn.mem.Calls())
		if r := steps[step](m); r.Status != 401 || r.problemCode(t) != code {
			t.Errorf("%s, %s = %d %s", name, step, r.Status, r.Body)
		}
		hn.wantNoCalls(before)
		if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventAuthFail || l["reason"] != code {
			t.Errorf("%s, %s: audit = %v", name, step, l)
		}
	}
	for step := range steps {
		check("garbage", step, started{Token: "garbage"}, "token_invalid")
		check("intake token", step, intake, "token_invalid")
		check("no size", step, started{Token: noSize}, "token_invalid")
		if step != "complete" {
			check("token of a single PUT", step, single, "token_invalid")
		}
	}
	move(time.Minute)
	for step := range steps {
		check("expired", step, good, "token_expired")
	}
	hn.wantOpen(1)
}

func TestMultipartRateLimits(t *testing.T) {
	hn := directHarness(t)
	hn.tokens.UploadRateLimit.PerSecond, hn.tokens.UploadRateLimit.Burst = 0.001, 1
	hn.rebuild()
	m := hn.start("a", 5)
	hn.partURL(m, 1)
	for _, r := range []resp{hn.askParts(m, `{"part_numbers":[1]}`), hn.step(http.MethodDelete, m, "", "")} {
		hn.wantProblem(r, 429, "rate_limited")
	}
	hn.tokens.RateLimit.PerSecond, hn.tokens.RateLimit.Burst, hn.tokens.RateLimit.Clients = 0.001, 1, 10
	hn.rebuild()
	hn.partURL(m, 1)
	n := started{Token: "garbage"}
	for _, r := range []resp{hn.askParts(n, `{"part_numbers":[1]}`), hn.step(http.MethodDelete, n, "", "")} {
		hn.wantProblem(r, 429, "rate_limited")
	}
}

func TestMultipartCORS(t *testing.T) {
	hn := directHarness(t)
	const app = "https://app.example.com"
	hn.tokens.CORSOrigins = []string{app}
	hn.rebuild()
	u := "/v1/u/" + hn.start("a", 5).Token
	for path, methods := range map[string]string{"": "POST, DELETE", "/parts": "POST"} {
		rec := hn.raw(http.MethodOptions, u+path, "Origin", app)
		if rec.Code != 204 || rec.Header().Get("Access-Control-Allow-Origin") != app || rec.Header().Get("Access-Control-Allow-Methods") != methods {
			t.Errorf("preflight %q = %d %v", path, rec.Code, rec.Header())
		}
	}
	if rec := hn.raw(http.MethodDelete, u, "Origin", app); rec.Code != 204 || rec.Header().Get("Access-Control-Allow-Origin") != app {
		t.Errorf("DELETE = %d %v", rec.Code, rec.Header())
	}
}

// TestMultipartFinishesAfterClientGone: neither step is left half done.
func TestMultipartFinishesAfterClientGone(t *testing.T) {
	hn := directHarness(t)
	m, etags := hn.sent("a", "hello", `"visibility":"public"`)
	hn.goneRequest(http.MethodPost, "/v1/u/"+m.Token+"/complete", partList(etags...), "")
	hn.wantStored("a", "hello", "public")
	hn.wantOpen(0)
}

// TestMultipartNeverLogged: neither a part URL, the upload ID, the token nor
// the key reaches a log, an audit line, a metric or an error answer.
func TestMultipartNeverLogged(t *testing.T) {
	hn := directHarness(t)
	k := "kyc/" + canary
	m := hn.start(k, 4)
	p := hn.partURL(m, 1)
	etag := toStore(t, http.MethodPut, p.URL, http.Header{}, "hello").Header.Get("ETag")
	var answers []resp
	hn.mem.Fail("ListParts", &backend.Error{Op: "ListParts", Kind: backend.ErrUnavailable, Cause: "x"})
	answers = append(answers, hn.join(m, etag))
	hn.mem.Fail("ListParts", nil)
	answers = append(answers, hn.askParts(m, `{"part_numbers":[2]}`), hn.join(m, `"x"`), hn.join(m, etag), hn.step(http.MethodDelete, m, "", ""))
	var got []int
	for _, r := range answers {
		got = append(got, r.Status)
	}
	if !slices.Equal(got, []int{503, 400, 400, 422, 404}) {
		t.Fatalf("statuses = %v", got)
	}
	_, sig, _ := strings.Cut(p.URL, "X-Amz-Signature=")
	sig, _, _ = strings.Cut(sig, "&")
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	places := map[string]string{"log": hn.logs.String(), "audit": hn.audit.String(), "metrics": string(mb)}
	for i, r := range answers {
		places[fmt.Sprint("answer ", i)] = string(r.Body)
	}
	for name, s := range places {
		for i, secret := range []string{canary, strings.TrimPrefix(m.Token, "v4.local.")[:40], sig, hn.claims(m.Token).UploadID} {
			if len(secret) < 8 {
				t.Fatalf("secret %d is empty: the test would see nothing", i)
			}
			if strings.Contains(s, secret) {
				t.Errorf("%s carries secret %d", name, i)
			}
		}
	}
}

// TestVanishedUpload: the store dropped an upload that RumbuFS was writing. The
// client may try again, so it is not an internal error.
func TestVanishedUpload(t *testing.T) {
	hn := newHarness(t)
	hn.hookStore(&storeHook{complete: func(func() (backend.ObjectInfo, error)) (backend.ObjectInfo, error) {
		return backend.ObjectInfo{}, &backend.Error{Op: "CompleteMultipart", Kind: backend.ErrNoSuchUpload}
	}})
	hn.wantProblem(hn.put("a", strings.Repeat("x", 9*mib)), 503, "backend_unavailable")
	hn.wantGone("a")
}
