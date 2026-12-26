package s3

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

func newCfgDriver(t *testing.T, endpoint string, mod func(*Config)) *Driver {
	t.Helper()
	c := Config{
		Endpoint: endpoint, Region: "us-east-1", Bucket: testBucket, PathStyle: true,
		AccessKeyID: testKeyID, SecretAccessKey: "fakefakefakefakefakefakefakefakefakefake",
	}
	if mod != nil {
		mod(&c)
	}
	d, err := newDriver(c, noRetry)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestListRequestAndPage(t *testing.T) {
	var q url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q = r.URL.Query()
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>b</Name><Prefix>p/</Prefix><KeyCount>3</KeyCount><MaxKeys>3</MaxKeys><Delimiter>/</Delimiter><IsTruncated>true</IsTruncated><NextContinuationToken>tok2</NextContinuationToken>`+
			`<Contents><Key>p/a</Key><LastModified>2026-01-02T03:04:05.000Z</LastModified><ETag>&quot;e1&quot;</ETag><Size>5</Size></Contents>`+
			`<Contents><Key>p/b c</Key><LastModified>2026-01-02T03:04:06.000Z</LastModified><ETag>&quot;e2&quot;</ETag><Size>7</Size></Contents>`+
			`<CommonPrefixes><Prefix>p/dir/</Prefix></CommonPrefixes></ListBucketResult>`)
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	pfx, err := key.ParsePrefix("p/")
	if err != nil {
		t.Fatal(err)
	}
	page, err := d.List(context.Background(), backend.ListOptions{Prefix: pfx, Delimiter: "/", Token: "tok1", MaxKeys: 3})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"list-type": "2", "prefix": "p/", "delimiter": "/", "continuation-token": "tok1", "max-keys": "3", "encoding-type": "url"}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("query %s = %q, want %q", k, q.Get(k), v)
		}
	}
	if q.Has("start-after") {
		t.Error("query has start-after")
	}
	if len(page.Objects) != 2 || page.Objects[0].Key != "p/a" || page.Objects[0].Size != 5 || page.Objects[0].ETag != `"e1"` ||
		page.Objects[1].Key != "p/b c" || page.Objects[0].LastModified.IsZero() {
		t.Errorf("Objects = %+v", page.Objects)
	}
	if len(page.Prefixes) != 1 || page.Prefixes[0] != "p/dir/" || !page.Truncated || page.NextToken != "tok2" {
		t.Errorf("page = %+v", page)
	}
}

// TestListNames: names are decoded when the store says that it encoded them,
// and only then. "a%2Bb" is itself a name.
func TestListNames(t *testing.T) {
	t.Parallel()
	page := func(encoding, name, folder string) string {
		return `<ListBucketResult>` + encoding + `<IsTruncated>true</IsTruncated><NextContinuationToken>t+%2B</NextContinuationToken>` +
			`<Contents><Key>` + name + `</Key></Contents><CommonPrefixes><Prefix>` + folder + `</Prefix></CommonPrefixes></ListBucketResult>`
	}
	const encoded = `<EncodingType>url</EncodingType>`
	for _, tc := range []struct{ encoding, name, folder, wantName, wantFolder string }{
		{encoded, "p%2Fa+b%20c%2Bd%2520e%1F%7F%EF%BF%BF%FF", "p/d+%2B/", "p/a b c+d%20e\x1f\x7f\uffff\xff", "p/d +/"},
		{"", "a+b%2Bc", "d+%2B/", "a+b%2Bc", "d+%2B/"},
	} {
		var qs []url.Values
		got, err := xmlServer(t, &qs, page(tc.encoding, tc.name, tc.folder)).List(context.Background(), backend.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Objects) != 1 || got.Objects[0].Key != tc.wantName || !slices.Equal(got.Prefixes, []string{tc.wantFolder}) || got.NextToken != "t+%2B" {
			t.Errorf("page = %+v, want %q and %q", got, tc.wantName, tc.wantFolder)
		}
	}
	for _, tc := range [][2]string{{"secret%zz", "d/"}, {"a", "secret%2/"}} {
		var qs []url.Values
		_, err := xmlServer(t, &qs, page(encoded, tc[0], tc[1])).List(context.Background(), backend.ListOptions{})
		if !errors.Is(err, backend.ErrBackend) || strings.Contains(err.Error(), "secret") {
			t.Errorf("a name that cannot be decoded: %v, want ErrBackend without the name", err)
		}
	}
}

// TestListRefusesWhatIsNoListing: a 200 without IsTruncated is an error, not an
// empty store and not the last page.
func TestListRefusesWhatIsNoListing(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		"", "ok", `{"status":"ok"}`, "<html><body>secret</body></html>", "<ListBucketResult></ListBucketResult>",
		"<ListBucketResult><Contents><Key>secret</Key></Contents></ListBucketResult>",
	} {
		for _, token := range []string{"", "t"} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
			page, err := newTestDriver(t, srv.URL).List(context.Background(), backend.ListOptions{Token: token})
			srv.Close()
			if !errors.Is(err, backend.ErrUnavailable) || len(page.Objects) != 0 || strings.Contains(err.Error(), "secret") {
				t.Errorf("body %q, token %q: %+v, %v; want ErrUnavailable", body, token, page, err)
			}
		}
	}
}

func TestListInvalidTokenMapped(t *testing.T) {
	// InvalidRequest is what Garage answers (400) to a continuation token it did not issue.
	for _, code := range []string{"InvalidArgument", "InvalidRequest"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, xmlErr(code))
		}))
		d := newTestDriver(t, srv.URL)
		_, err := d.List(context.Background(), backend.ListOptions{Token: "bad"})
		if !errors.Is(err, backend.ErrInvalidToken) {
			t.Errorf("%s with token: %v, want ErrInvalidToken", code, err)
		}
		_, err = d.List(context.Background(), backend.ListOptions{})
		if !errors.Is(err, backend.ErrBackend) {
			t.Errorf("%s without token: %v, want ErrBackend", code, err)
		}
		srv.Close()
	}
	// R2 answers InvalidContinuation; any 4xx maps, a 5xx does not.
	for _, tc := range []struct {
		status int
		want   error
	}{{400, backend.ErrInvalidToken}, {422, backend.ErrInvalidToken}, {500, backend.ErrUnavailable}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, xmlErr("InvalidContinuation"))
		}))
		d := newTestDriver(t, srv.URL)
		_, err := d.List(context.Background(), backend.ListOptions{Token: "bad"})
		if tc.status < 500 && !errors.Is(err, tc.want) {
			t.Errorf("InvalidContinuation %d with token: %v, want %v", tc.status, err, tc.want)
		}
		if tc.status >= 500 && errors.Is(err, backend.ErrInvalidToken) {
			t.Errorf("InvalidContinuation %d with token: %v, must not map", tc.status, err)
		}
		if tc.status < 500 {
			_, err = d.List(context.Background(), backend.ListOptions{})
			if !errors.Is(err, backend.ErrBackend) {
				t.Errorf("InvalidContinuation %d without token: %v, want ErrBackend", tc.status, err)
			}
		}
		srv.Close()
	}
}

func headHandler(w http.ResponseWriter) {
	w.Header().Set("ETag", `"e"`)
	w.Header().Set("Content-Length", "3")
	w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
}

func TestCopyRequest(t *testing.T) {
	var mu sync.Mutex
	var sent http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			mu.Lock()
			sent = r.Header.Clone()
			mu.Unlock()
			_, _ = io.WriteString(w, `<CopyObjectResult><ETag>"e"</ETag><LastModified>2026-01-02T03:04:05.000Z</LastModified></CopyObjectResult>`)
			return
		}
		headHandler(w)
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	_, err := d.Copy(context.Background(), mustKey(t, "a b+c%d?e#f"), mustKey(t, "dst/x"), backend.CopyOptions{
		IfMatch:  `"abc"`,
		Headers:  backend.ContentHeaders{ContentType: "text/plain", CacheControl: "no-store", Expires: "0"},
		Metadata: map[string]string{"rumbufs-v": "1"},
		Preserve: map[string]string{"storage-class": "STANDARD_IA", "sse": "aws:kms", "sse-kms-key-id": "kid", "website-redirect": "/r", "junk": "x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	checks := map[string]string{
		"X-Amz-Copy-Source":                           testBucket + "/a%20b%2Bc%25d%3Fe%23f",
		"X-Amz-Metadata-Directive":                    "REPLACE",
		"Expires":                                     "0",
		"X-Amz-Copy-Source-If-Match":                  `"abc"`,
		"X-Amz-Meta-Rumbufs-V":                        "1",
		"X-Amz-Storage-Class":                         "STANDARD_IA",
		"Content-Type":                                "text/plain",
		"Cache-Control":                               "no-store",
		"X-Amz-Server-Side-Encryption":                "aws:kms",
		"X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id": "kid",
		"X-Amz-Website-Redirect-Location":             "/r",
	}
	for k, v := range checks {
		if got := sent.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestCopyOmitsEmptyPreserve(t *testing.T) {
	var mu sync.Mutex
	var sent http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			mu.Lock()
			sent = r.Header.Clone()
			mu.Unlock()
			_, _ = io.WriteString(w, `<CopyObjectResult><ETag>"e"</ETag></CopyObjectResult>`)
			return
		}
		headHandler(w)
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	_, err := d.Copy(context.Background(), mustKey(t, "a"), mustKey(t, "b"), backend.CopyOptions{
		Preserve: map[string]string{"sse": "AES256", "sse-kms-key-id": "", "storage-class": ""},
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, h := range []string{"X-Amz-Storage-Class", "X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id", "X-Amz-Website-Redirect-Location", "Expires", "X-Amz-Copy-Source-If-Match"} {
		if _, ok := sent[h]; ok {
			t.Errorf("header %s was sent: %q", h, sent.Get(h))
		}
	}
	if sent.Get("X-Amz-Server-Side-Encryption") != "AES256" {
		t.Errorf("sse = %q", sent.Get("X-Amz-Server-Side-Encryption"))
	}
}

func TestCopyStale412(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(412)
		_, _ = io.WriteString(w, xmlErr("PreconditionFailed"))
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	_, err := d.Copy(context.Background(), mustKey(t, "a"), mustKey(t, "b"), backend.CopyOptions{IfMatch: `"x"`})
	if !errors.Is(err, backend.ErrPreconditionFailed) {
		t.Fatalf("err = %v", err)
	}
}

func TestHeadReadsHeadersAndPreserve(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		headHandler(w)
		h := w.Header()
		h.Set("Expires", "0")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Disposition", "inline")
		h.Set("Content-Encoding", "gzip")
		h.Set("Content-Language", "en")
		h.Set("X-Amz-Storage-Class", "GLACIER")
		h.Set("X-Amz-Server-Side-Encryption", "aws:kms")
		h.Set("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id", "kid")
		h.Set("X-Amz-Website-Redirect-Location", "/r")
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	info, err := d.Head(context.Background(), mustKey(t, "a"), backend.Conditions{})
	if err != nil {
		t.Fatal(err)
	}
	if info.Expires != "0" || info.CacheControl != "no-store" || info.ContentDisposition != "inline" || info.ContentEncoding != "gzip" || info.ContentLanguage != "en" {
		t.Errorf("info = %+v", info)
	}
	want := map[string]string{"storage-class": "GLACIER", "sse": "aws:kms", "sse-kms-key-id": "kid", "website-redirect": "/r"}
	if len(info.Preserve) != len(want) {
		t.Errorf("Preserve = %v", info.Preserve)
	}
	for k, v := range want {
		if info.Preserve[k] != v {
			t.Errorf("Preserve[%s] = %q, want %q", k, info.Preserve[k], v)
		}
	}
}

func TestHeadPreserveAbsent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { headHandler(w) }))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	info, err := d.Head(context.Background(), mustKey(t, "a"), backend.Conditions{})
	if err != nil || len(info.Preserve) != 0 {
		t.Fatalf("info = %+v, err = %v", info, err)
	}
}

func TestThrottlingMapped(t *testing.T) {
	rows := []struct {
		name   string
		status int
		code   string
		kind   error
	}{
		{"503 SlowDown", 503, "SlowDown", backend.ErrThrottled},
		{"429", 429, "", backend.ErrThrottled},
		{"429 code", 429, "TooManyRequests", backend.ErrThrottled},
		{"503 InternalError", 503, "InternalError", backend.ErrUnavailable},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(r.status)
				if r.code != "" {
					_, _ = io.WriteString(w, xmlErr(r.code))
				}
			}))
			defer srv.Close()
			d := newTestDriver(t, srv.URL)
			_, err := d.Get(context.Background(), mustKey(t, "a"), backend.GetOptions{})
			if !errors.Is(err, r.kind) {
				t.Fatalf("err = %v, want %v", err, r.kind)
			}
		})
	}
}

func Test304CarriesLastModified(t *testing.T) {
	lm := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"e"`)
		w.Header().Set("Last-Modified", lm.Format(http.TimeFormat))
		w.WriteHeader(304)
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	_, err := d.Head(context.Background(), mustKey(t, "a"), backend.Conditions{})
	var be *backend.Error
	if !errors.As(err, &be) || !errors.Is(err, backend.ErrNotModified) || !be.LastModified.Equal(lm) {
		t.Fatalf("err = %+v", err)
	}
}

func TestPostWriteHeadFailureIsUnverified(t *testing.T) {
	date := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(500)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Date", date.Format(http.TimeFormat))
		w.Header().Set("ETag", `"abc"`)
		if r.Header.Get("X-Amz-Copy-Source") != "" {
			_, _ = io.WriteString(w, `<CopyObjectResult><ETag>"abc"</ETag></CopyObjectResult>`)
		}
		if r.Method == http.MethodPost {
			_, _ = io.WriteString(w, `<CompleteMultipartUploadResult><ETag>"abc"</ETag></CompleteMultipartUploadResult>`)
		}
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	check := func(name string, info backend.ObjectInfo, err error) {
		t.Helper()
		if info.ETag != `"abc"` || !info.LastModified.Equal(date) {
			t.Errorf("%s: info ETag %q LastModified %v, want the write's own", name, info.ETag, info.LastModified)
		}
		var be *backend.Error
		if !errors.As(err, &be) || !errors.Is(err, backend.ErrUnverified) {
			t.Fatalf("%s: err = %v, want ErrUnverified", name, err)
		}
		if be.ETag != `"abc"` || !be.LastModified.Equal(date) {
			t.Errorf("%s: ETag %q LastModified %v, want %v", name, be.ETag, be.LastModified, date)
		}
	}
	info, err := d.Put(context.Background(), mustKey(t, "a"), strings.NewReader("abc"), 3, backend.PutOptions{})
	check("Put", info, err)
	info, err = d.CompleteMultipart(context.Background(), mustKey(t, "a"), "up", []backend.CompletedPart{{Number: 1, ETag: `"p"`}}, backend.WriteCondition{})
	check("CompleteMultipart", info, err)
	info, err = d.Copy(context.Background(), mustKey(t, "a"), mustKey(t, "b"), backend.CopyOptions{})
	if !errors.Is(err, backend.ErrUnverified) {
		t.Errorf("Copy: err = %v, want ErrUnverified", err)
	}
	if info.ETag == "" || info.LastModified.IsZero() {
		t.Errorf("Copy: info = %+v, want ETag and LastModified set", info)
	}
}

func TestChecksumsMode(t *testing.T) {
	for _, mode := range []string{"when_supported", "when_required", ""} {
		t.Run(mode, func(t *testing.T) {
			var mu sync.Mutex
			var sent http.Header
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut {
					mu.Lock()
					sent = r.Header.Clone()
					mu.Unlock()
					_, _ = io.Copy(io.Discard, r.Body)
					w.Header().Set("ETag", `"e"`)
					return
				}
				headHandler(w)
			}))
			defer srv.Close()
			d := newCfgDriver(t, srv.URL, func(c *Config) { c.Checksums = mode })
			if _, err := d.Put(context.Background(), mustKey(t, "a"), strings.NewReader("abc"), 3, backend.PutOptions{}); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			has := false
			for k := range sent {
				if strings.HasPrefix(strings.ToLower(k), "x-amz-checksum-") || strings.EqualFold(k, "x-amz-sdk-checksum-algorithm") || strings.EqualFold(k, "x-amz-trailer") {
					has = true
				}
			}
			if has != (mode == "when_supported") {
				t.Errorf("mode %q: checksum header present = %v; headers %v", mode, has, sent)
			}
		})
	}
}

func TestChecksumsInvalidMode(t *testing.T) {
	_, err := New(Config{Region: "r", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s", Checksums: "bogus"})
	if err == nil {
		t.Fatal("bogus checksum mode accepted")
	}
}

func TestTransportLimits(t *testing.T) {
	d := newCfgDriver(t, "http://127.0.0.1:1", func(c *Config) { c.MaxConns = 17 })
	if d.tr.MaxConnsPerHost != 17 {
		t.Errorf("MaxConnsPerHost = %d, want 17", d.tr.MaxConnsPerHost)
	}
}

func TestCloseIdleConnections(t *testing.T) {
	var mu sync.Mutex
	states := map[string][]http.ConnState{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { headHandler(w) }))
	srv.Config.ConnState = func(c net.Conn, s http.ConnState) {
		mu.Lock()
		states[c.RemoteAddr().String()] = append(states[c.RemoteAddr().String()], s)
		mu.Unlock()
	}
	srv.Start()
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	if _, err := d.Head(context.Background(), mustKey(t, "a"), backend.Conditions{}); err != nil {
		t.Fatal(err)
	}
	d.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		closed := 0
		for _, ss := range states {
			if ss[len(ss)-1] == http.StateClosed {
				closed++
			}
		}
		n := len(states)
		mu.Unlock()
		if n > 0 && closed == n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("idle connection still open after Close")
}

func TestGetReadsHeadersAndPreserve(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("ETag", `"e"`)
		h.Set("Expires", "0")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Language", "en")
		h.Set("X-Amz-Storage-Class", "GLACIER")
		_, _ = io.WriteString(w, "abc")
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	o, err := d.Get(context.Background(), mustKey(t, "a"), backend.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.Body.Close() }()
	if o.Info.Expires != "0" || o.Info.CacheControl != "no-store" || o.Info.ContentLanguage != "en" || o.Info.Preserve["storage-class"] != "GLACIER" {
		t.Errorf("info = %+v", o.Info)
	}
}

func TestPutSendsConditions(t *testing.T) {
	type seen struct{ method, ifMatch, ifNone string }
	var mu sync.Mutex
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Method != http.MethodHead {
			mu.Lock()
			got = append(got, seen{r.Method, r.Header.Get("If-Match"), r.Header.Get("If-None-Match")})
			mu.Unlock()
		}
		w.Header().Set("ETag", `"abc"`)
		if r.Method == http.MethodPost {
			_, _ = io.WriteString(w, `<CompleteMultipartUploadResult><ETag>"abc"</ETag></CompleteMultipartUploadResult>`)
		}
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	ctx := context.Background()
	k := mustKey(t, "a")
	parts := []backend.CompletedPart{{Number: 1, ETag: `"p"`}}
	put := func(c backend.WriteCondition) {
		if _, err := d.Put(ctx, k, strings.NewReader("abc"), 3, backend.PutOptions{Cond: c}); err != nil && !errors.Is(err, backend.ErrUnverified) {
			t.Fatal(err)
		}
	}
	complete := func(c backend.WriteCondition) {
		if _, err := d.CompleteMultipart(ctx, k, "up", parts, c); err != nil && !errors.Is(err, backend.ErrUnverified) {
			t.Fatal(err)
		}
	}
	put(backend.WriteCondition{IfMatch: `"v1"`})
	put(backend.WriteCondition{IfNoneMatch: true})
	put(backend.WriteCondition{})
	complete(backend.WriteCondition{IfMatch: `"v1"`})
	complete(backend.WriteCondition{IfNoneMatch: true})
	complete(backend.WriteCondition{})
	want := []seen{
		{"PUT", `"v1"`, ""}, {"PUT", "", "*"}, {"PUT", "", ""},
		{"POST", `"v1"`, ""}, {"POST", "", "*"}, {"POST", "", ""},
	}
	if len(got) != len(want) {
		t.Fatalf("requests = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("request %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestConditionalConflictMaps(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(409)
		_, _ = io.WriteString(w, xmlErr("ConditionalRequestConflict"))
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	_, err := d.Put(context.Background(), mustKey(t, "a"), strings.NewReader("abc"), 3, backend.PutOptions{Cond: backend.WriteCondition{IfNoneMatch: true}})
	if !errors.Is(err, backend.ErrPreconditionFailed) {
		t.Fatalf("Put: err = %v", err)
	}
	_, err = d.CompleteMultipart(context.Background(), mustKey(t, "a"), "up", []backend.CompletedPart{{Number: 1, ETag: `"p"`}}, backend.WriteCondition{IfNoneMatch: true})
	if !errors.Is(err, backend.ErrPreconditionFailed) {
		t.Fatalf("Complete: err = %v", err)
	}
}
