package s3

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
)

func parse(t *testing.T, p backend.PresignedRequest) (*url.URL, []string) {
	t.Helper()
	u, err := url.Parse(p.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u, strings.Split(u.Query().Get("X-Amz-SignedHeaders"), ";")
}

// TestPresignPutSignsEverything pins what S1 relies on: every header that
// decides access is signed as a header, and none moves to the query, where a
// store would ignore it. An SDK upgrade that changes this fails here.
func TestPresignPutSignsEverything(t *testing.T) {
	t.Parallel()
	for _, sums := range []string{"when_required", "when_supported"} {
		d := newCfgDriver(t, "https://s3.example", func(c *Config) { c.Checksums = sums })
		p, err := d.PresignPut(context.Background(), mustKey(t, "dir/a b+c.png"), backend.PutOptions{
			ContentType: "image/png",
			Metadata:    map[string]string{"rumbufs-visibility": "private", "rumbufs-classification": "pii"},
			Cond:        backend.WriteCondition{IfNoneMatch: true},
		}, 90*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{
			"content-type": "image/png", "if-none-match": "*",
			"x-amz-meta-rumbufs-visibility": "private", "x-amz-meta-rumbufs-classification": "pii",
		}
		if p.Method != http.MethodPut || !maps.Equal(p.Headers, want) {
			t.Errorf("%s: %s with headers %v, want %v", sums, p.Method, p.Headers, want)
		}
		u, signed := parse(t, p)
		if wantSigned := append(slices.Sorted(maps.Keys(want)), "host"); !slices.Equal(slices.Sorted(slices.Values(signed)), slices.Sorted(slices.Values(wantSigned))) {
			t.Errorf("%s: signed headers %v, want %v", sums, signed, wantSigned)
		}
		var names []string
		for n := range u.Query() {
			names = append(names, n)
		}
		slices.Sort(names)
		if want := []string{"X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires", "X-Amz-Signature", "X-Amz-SignedHeaders", "x-id"}; !slices.Equal(names, want) {
			t.Errorf("%s: query %v, want %v", sums, names, want)
		}
		if got := u.Query().Get("X-Amz-Expires"); got != "90" {
			t.Errorf("%s: X-Amz-Expires = %q", sums, got)
		}
		if u.EscapedPath() != "/"+testBucket+"/dir/a%20b%2Bc.png" {
			t.Errorf("%s: path %q", sums, u.EscapedPath())
		}
		if strings.Contains(p.URL, "fakefake") {
			t.Errorf("%s: the URL holds the secret key", sums)
		}
	}
}

func TestPresignPutDefaults(t *testing.T) {
	t.Parallel()
	d := newTestDriver(t, "https://s3.example")
	p, err := d.PresignPut(context.Background(), mustKey(t, "k"), backend.PutOptions{Cond: backend.WriteCondition{IfMatch: `"e"`}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"content-type": "application/octet-stream", "if-match": `"e"`}; !maps.Equal(p.Headers, want) {
		t.Errorf("headers %v, want %v", p.Headers, want)
	}
}

func TestPresignGetAndPart(t *testing.T) {
	t.Parallel()
	for _, sums := range []string{"when_required", "when_supported"} {
		d := newCfgDriver(t, "https://s3.example", func(c *Config) { c.Checksums = sums })
		ctx := context.Background()
		get, err := d.PresignGet(ctx, mustKey(t, "k"), backend.PresignGetOptions{ContentType: "text/csv", ContentDisposition: "attachment", CacheControl: "no-store"}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		u, signed := parse(t, get)
		q := u.Query()
		if get.Method != http.MethodGet || len(get.Headers) != 0 || !slices.Equal(signed, []string{"host"}) {
			t.Errorf("%s: GET %s, headers %v, signed %v: a link must need no header", sums, get.Method, get.Headers, signed)
		}
		if q.Get("response-content-type") != "text/csv" || q.Get("response-content-disposition") != "attachment" || q.Get("response-cache-control") != "no-store" {
			t.Errorf("%s: response headers in %v", sums, slices.Sorted(maps.Keys(q)))
		}
		plain, err := d.PresignGet(ctx, mustKey(t, "k"), backend.PresignGetOptions{}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(plain.URL, "response-") {
			t.Errorf("%s: a plain GET overrides response headers", sums)
		}
		part, err := d.PresignPart(ctx, mustKey(t, "k"), "up/1+2", 10000, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		u, signed = parse(t, part)
		if part.Method != http.MethodPut || len(part.Headers) != 0 || !slices.Equal(signed, []string{"host"}) ||
			u.Query().Get("partNumber") != "10000" || u.Query().Get("uploadId") != "up/1+2" {
			t.Errorf("%s: part %s, headers %v, signed %v", sums, part.Method, part.Headers, signed)
		}
	}
	d := newTestDriver(t, "https://s3.example")
	for _, tc := range []struct {
		id string
		n  int32
	}{{"", 1}, {"id", 0}, {"id", -1}, {"id", 10001}} {
		if _, err := d.PresignPart(context.Background(), mustKey(t, "k"), tc.id, tc.n, time.Minute); !errors.Is(err, backend.ErrBackend) {
			t.Errorf("part %d of %q: %v", tc.n, tc.id, err)
		}
	}
}

// TestPresignRefusesLifetimes: the SDK turns a zero lifetime into 15 minutes
// and drops part seconds, so the driver must refuse both.
// TestPresignEndpoint: every presigned URL is signed for the address that
// clients use, and the driver's own calls still go to the store's.
func TestPresignEndpoint(t *testing.T) {
	t.Parallel()
	var hosts []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { hosts = append(hosts, r.Host) }))
	t.Cleanup(srv.Close)
	const public = "https://files.example.com"
	split := newCfgDriver(t, srv.URL, func(c *Config) { c.PresignEndpoint = public })
	same := newTestDriver(t, public) // signs for that address without the setting.
	urls := func(d *Driver) []string {
		ctx, k := context.Background(), mustKey(t, "a/b")
		get, err1 := d.PresignGet(ctx, k, backend.PresignGetOptions{}, time.Minute)
		put, err2 := d.PresignPut(ctx, k, backend.PutOptions{Metadata: map[string]string{"rumbufs-visibility": "private"}}, time.Minute)
		part, err3 := d.PresignPart(ctx, k, "u", 1, time.Minute)
		if err := errors.Join(err1, err2, err3); err != nil {
			t.Fatal(err)
		}
		return []string{get.URL, put.URL, part.URL}
	}
	var got, want []string
	for range 5 { // equal once both sign in the same second.
		if got, want = urls(split), urls(same); slices.Equal(got, want) {
			break
		}
	}
	if !slices.Equal(got, want) || !strings.HasPrefix(got[0], public+"/"+testBucket+"/a/b?") {
		t.Errorf("signed\n%q\nwant\n%q", got, want)
	}
	if _, err := split.Head(context.Background(), mustKey(t, "a/b"), backend.Conditions{}); err != nil {
		t.Fatal(err)
	}
	if want := []string{strings.TrimPrefix(srv.URL, "http://")}; !slices.Equal(hosts, want) {
		t.Errorf("the driver called %v, want %v", hosts, want)
	}

	hosted := newCfgDriver(t, srv.URL, func(c *Config) { c.PresignEndpoint, c.PathStyle = public, false })
	if u := urls(hosted)[0]; !strings.HasPrefix(u, "https://"+testBucket+".files.example.com/a/b?") {
		t.Errorf("without path style: %s", u)
	}
	if _, err := New(Config{Region: "r", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s", PresignEndpoint: "files.example.com"}); err == nil {
		t.Error("an address without a scheme was accepted")
	}
}

func TestPresignRefusesLifetimes(t *testing.T) {
	t.Parallel()
	d := newTestDriver(t, "https://s3.example")
	ctx, k := context.Background(), mustKey(t, "k")
	for _, ttl := range []time.Duration{0, -time.Minute, time.Millisecond, 1500 * time.Millisecond, backend.MaxPresignTTL + time.Second} {
		get, err1 := d.PresignGet(ctx, k, backend.PresignGetOptions{}, ttl)
		put, err2 := d.PresignPut(ctx, k, backend.PutOptions{}, ttl)
		part, err3 := d.PresignPart(ctx, k, "u", 1, ttl)
		for op, err := range map[string]error{"GET": err1, "PUT": err2, "part": err3} {
			if !errors.Is(err, backend.ErrBackend) {
				t.Errorf("%s with a lifetime of %v: %v", op, ttl, err)
			}
		}
		if get.URL+put.URL+part.URL != "" {
			t.Errorf("a refused lifetime of %v still gave a URL", ttl)
		}
	}
}

// xmlServer answers every request with body and records the queries.
func xmlServer(t *testing.T, queries *[]url.Values, bodies ...string) *Driver {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*queries = append(*queries, r.URL.Query())
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>`+bodies[min(len(*queries), len(bodies))-1])
	}))
	t.Cleanup(srv.Close)
	return newTestDriver(t, srv.URL)
}

func TestListPartsRequestAndPage(t *testing.T) {
	t.Parallel()
	var qs []url.Values
	d := xmlServer(t, &qs, `<ListPartsResult><IsTruncated>true</IsTruncated><NextPartNumberMarker>7</NextPartNumberMarker>`+
		`<Part><PartNumber>4</PartNumber><ETag>"a"</ETag><Size>5</Size></Part><Part><PartNumber>7</PartNumber><ETag>"b"</ETag><Size>6</Size></Part></ListPartsResult>`)
	ctx := context.Background()
	page, err := d.ListParts(ctx, mustKey(t, "k"), "u1", backend.ListPartsOptions{After: 3, Max: 2})
	if err != nil {
		t.Fatal(err)
	}
	if want := []backend.Part{{Number: 4, ETag: `"a"`, Size: 5}, {Number: 7, ETag: `"b"`, Size: 6}}; !page.Truncated || !slices.Equal(page.Parts, want) {
		t.Errorf("page = %+v", page)
	}
	if _, err := d.ListParts(ctx, mustKey(t, "k"), "u1", backend.ListPartsOptions{}); err != nil {
		t.Fatal(err)
	}
	if q := qs[0]; q.Get("uploadId") != "u1" || q.Get("part-number-marker") != "3" || q.Get("max-parts") != "2" {
		t.Errorf("query %v", q)
	}
	if q := qs[1]; q.Has("part-number-marker") || q.Has("max-parts") {
		t.Errorf("the first page asks with %v", q)
	}
}

func TestListMultipartUploadsPaging(t *testing.T) {
	t.Parallel()
	const up = `<Upload><Key>a b</Key><UploadId>u1</UploadId><Initiated>2026-01-02T03:04:05.000Z</Initiated></Upload>`
	page := func(s string) string { return `<ListMultipartUploadsResult>` + s + `</ListMultipartUploadsResult>` }
	ctx := context.Background()

	var qs []url.Values
	d := xmlServer(t, &qs,
		page(`<IsTruncated>true</IsTruncated><NextKeyMarker>a b</NextKeyMarker><NextUploadIdMarker>u1</NextUploadIdMarker>`+up),
		page(`<IsTruncated>false</IsTruncated>`))
	got, err := d.ListMultipartUploads(ctx, backend.ListUploadsOptions{Max: 1})
	if err != nil {
		t.Fatal(err)
	}
	if want := (backend.Upload{Key: "a b", ID: "u1", Initiated: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}); len(got.Uploads) != 1 || got.Uploads[0] != want || !got.Truncated || got.NextToken == "" {
		t.Fatalf("page = %+v", got)
	}
	last, err := d.ListMultipartUploads(ctx, backend.ListUploadsOptions{Token: got.NextToken})
	if err != nil || last.Truncated || last.NextToken != "" || len(last.Uploads) != 0 {
		t.Fatalf("last page = %+v, %v", last, err)
	}
	if q := qs[0]; q.Get("max-uploads") != "1" || q.Has("key-marker") || q.Has("upload-id-marker") || q.Has("prefix") || q.Get("encoding-type") != "url" {
		t.Errorf("first query %v", q)
	}
	if q := qs[1]; q.Get("key-marker") != "a b" || q.Get("upload-id-marker") != "u1" || q.Has("max-uploads") {
		t.Errorf("second query %v", q)
	}

	// A store that leaves the markers out pages from the last upload; one
	// that repeats itself, or sends nothing to go on from, is an error.
	qs = nil
	d = xmlServer(t, &qs, page(`<IsTruncated>true</IsTruncated>`+up))
	got, err = d.ListMultipartUploads(ctx, backend.ListUploadsOptions{})
	if err != nil || got.NextToken == "" {
		t.Fatalf("no markers: %+v, %v", got, err)
	}
	if _, err := d.ListMultipartUploads(ctx, backend.ListUploadsOptions{Token: got.NextToken}); !errors.Is(err, backend.ErrBackend) {
		t.Errorf("the same page again: %v, want ErrBackend", err)
	}
	qs = nil
	d = xmlServer(t, &qs, page(`<IsTruncated>true</IsTruncated>`))
	if _, err := d.ListMultipartUploads(ctx, backend.ListUploadsOptions{}); !errors.Is(err, backend.ErrBackend) {
		t.Errorf("an empty truncated page: %v, want ErrBackend", err)
	}

	qs = nil
	d = xmlServer(t, &qs, page(`<IsTruncated>true</IsTruncated>`+up), page(`<IsTruncated>true</IsTruncated>`))
	if got, err = d.ListMultipartUploads(ctx, backend.ListUploadsOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ListMultipartUploads(ctx, backend.ListUploadsOptions{Token: got.NextToken}); !errors.Is(err, backend.ErrBackend) {
		t.Errorf("an empty truncated second page: %v, want ErrBackend", err)
	}

	// Encoded names: the marker goes back as the store holds the key, bytes that
	// are not UTF-8 included.
	const odd = "a +%2B\x1f\uffff\xff"
	name := url.QueryEscape(odd)
	encoded := func(marker, name string) string {
		return page(`<EncodingType>url</EncodingType><IsTruncated>true</IsTruncated><NextKeyMarker>` + marker + `</NextKeyMarker><Upload><Key>` + name + `</Key><UploadId>u1</UploadId></Upload>`)
	}
	for _, marker := range []string{name, ""} {
		qs = nil
		d = xmlServer(t, &qs, encoded(marker, name), page(`<IsTruncated>false</IsTruncated>`))
		if got, err = d.ListMultipartUploads(ctx, backend.ListUploadsOptions{}); err != nil || len(got.Uploads) != 1 || got.Uploads[0].Key != odd {
			t.Fatalf("encoded: %+v, %v", got, err)
		}
		if _, err = d.ListMultipartUploads(ctx, backend.ListUploadsOptions{Token: got.NextToken}); err != nil || qs[1].Get("key-marker") != odd {
			t.Errorf("the next page asks for %q, want %q (%v)", qs[1].Get("key-marker"), odd, err)
		}
	}
	for _, tc := range [][2]string{{"secret%zz", "a"}, {"a", "secret%zz"}} {
		qs = nil
		if _, err = xmlServer(t, &qs, encoded(tc[0], tc[1])).ListMultipartUploads(ctx, backend.ListUploadsOptions{}); !errors.Is(err, backend.ErrBackend) || strings.Contains(err.Error(), "secret") {
			t.Errorf("a name that cannot be decoded: %v, want ErrBackend without the name", err)
		}
	}

	// Several uploads of one key: the ID alone moves the marker on.
	mark := func(id string) string {
		return page(`<IsTruncated>true</IsTruncated><NextKeyMarker>k</NextKeyMarker><NextUploadIdMarker>` + id + `</NextUploadIdMarker>`)
	}
	qs = nil
	d = xmlServer(t, &qs, mark("u1"), mark("u2"))
	for range 2 {
		if got, err = d.ListMultipartUploads(ctx, backend.ListUploadsOptions{Token: got.NextToken}); err != nil {
			t.Fatalf("a page of the same key with another ID: %v", err)
		}
	}

	calls := len(qs)
	for _, token := range []string{"%", "bm90IGpzb24", "e30", "eyJrIjoiIiwidSI6IngifQ"} { // not base64, not JSON, {}, an empty key
		if _, err := d.ListMultipartUploads(ctx, backend.ListUploadsOptions{Token: token}); !errors.Is(err, backend.ErrInvalidToken) {
			t.Errorf("token %q: %v, want ErrInvalidToken", token, err)
		}
	}
	if len(qs) != calls {
		t.Error("a bad token reached the store")
	}
}

func TestNoSuchUploadMapped(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, xmlErr("NoSuchUpload"))
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	ctx, k := context.Background(), mustKey(t, "k")
	_, parts := d.ListParts(ctx, k, "u", backend.ListPartsOptions{})
	_, done := d.CompleteMultipart(ctx, k, "u", []backend.CompletedPart{{Number: 1, ETag: `"e"`}}, backend.WriteCondition{})
	for op, err := range map[string]error{"ListParts": parts, "CompleteMultipart": done, "AbortMultipart": d.AbortMultipart(ctx, k, "u")} {
		if !errors.Is(err, backend.ErrNoSuchUpload) || errors.Is(err, backend.ErrNotFound) {
			t.Errorf("%s: %v, want ErrNoSuchUpload and not ErrNotFound", op, err)
		}
	}
}
