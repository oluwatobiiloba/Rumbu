package s3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// recorder answers every request itself and keeps where it was going.
type recorder struct{ reqs []*http.Request }

func (r *recorder) Do(q *http.Request) (*http.Response, error) {
	r.reqs = append(r.reqs, q)
	return nil, errors.New("not sent")
}

// everyCall runs each backend operation with k as every key it takes.
func everyCall(t *testing.T, d *Driver, k key.Key) (presigned []string) {
	t.Helper()
	ctx := context.Background()
	body := func() io.ReadSeeker { return strings.NewReader("x") }
	p, err := key.ParsePrefix(k.Raw())
	if err != nil {
		t.Fatal(err)
	}
	put := backend.PutOptions{ContentType: "text/plain", Metadata: map[string]string{"rumbufs-filename": "http://evil.example/"}}
	_, _ = d.Head(ctx, k, backend.Conditions{})
	_, _ = d.Get(ctx, k, backend.GetOptions{})
	_, _ = d.Put(ctx, k, body(), 1, put)
	_ = d.Delete(ctx, k)
	_, _ = d.Copy(ctx, k, k, backend.CopyOptions{})
	_, _ = d.List(ctx, backend.ListOptions{Prefix: p, Delimiter: "/", Token: "http://evil.example/"}) //nolint:gosec // not a credential.
	_, _ = d.CreateMultipart(ctx, k, put)
	_, _ = d.UploadPart(ctx, k, "http://evil.example/", 1, body(), 1)
	_, _ = d.CompleteMultipart(ctx, k, "http://evil.example/", []backend.CompletedPart{{Number: 1, ETag: `"x"`}}, backend.WriteCondition{})
	_ = d.AbortMultipart(ctx, k, "http://evil.example/")
	_, _ = d.ListParts(ctx, k, "http://evil.example/", backend.ListPartsOptions{})
	_, _ = d.ListMultipartUploads(ctx, backend.ListUploadsOptions{})
	_ = d.CheckBucket(ctx)
	for _, sign := range []func() (backend.PresignedRequest, error){
		func() (backend.PresignedRequest, error) {
			return d.PresignGet(ctx, k, backend.PresignGetOptions{ContentDisposition: "http://evil.example/"}, time.Minute)
		},
		func() (backend.PresignedRequest, error) { return d.PresignPut(ctx, k, put, time.Minute) },
		func() (backend.PresignedRequest, error) {
			return d.PresignPart(ctx, k, "http://evil.example/", 1, time.Minute)
		},
	} {
		r, err := sign()
		if err != nil {
			t.Fatal(err)
		}
		presigned = append(presigned, r.URL)
	}
	return presigned
}

// TestOutboundAddress: nothing a caller names changes the scheme, the host or
// the bucket of a request to the store. Keys are the only caller text that
// reaches a URL path.
func TestOutboundAddress(t *testing.T) {
	const calls = 13
	for _, style := range []struct {
		path         bool
		host, prefix string
	}{{true, "store.example:9443", "/bkt"}, {false, "bkt.store.example:9443", "/"}} {
		accepted := 0
		for _, raw := range []string{
			"plain", "http://evil.example/x", "/evil.example/x", "//evil.example/x", "@evil.example/", "user:pw@evil.example", "evil.example:80/x",
			"?host=evil.example", "#evil.example", "%2F%2Fevil.example", "\\\\evil.example\\x", "a b+c", "évil.example", ".evil.example", "bkt2/x",
		} {
			k, err := key.Parse(raw)
			if err != nil {
				continue // refused before any store is asked.
			}
			accepted++
			rec := &recorder{}
			d, err := newDriver(Config{
				Endpoint: "https://store.example:9443", Region: "eu-west-1", Bucket: "bkt", PathStyle: style.path,
				AccessKeyID: "AKID", SecretAccessKey: "SECRET",
			}, func(o *awss3.Options) { o.HTTPClient, o.RetryMaxAttempts = rec, 1 })
			if err != nil {
				t.Fatal(err)
			}
			if d.tr.Proxy != nil {
				t.Fatal("the driver takes a proxy from the environment")
			}
			urls := everyCall(t, d, k)
			if len(rec.reqs) != calls {
				t.Fatalf("%q: %d requests, want %d", raw, len(rec.reqs), calls)
			}
			for _, r := range rec.reqs {
				if r.URL.Scheme != "https" || r.URL.Host != style.host || (r.Host != "" && r.Host != style.host) || r.URL.User != nil ||
					!strings.HasPrefix(r.URL.Path, style.prefix) || (style.path && len(r.URL.Path) > 4 && r.URL.Path[4] != '/') {
					t.Errorf("%q: %s goes to %s (Host %q)", raw, r.Method, r.URL, r.Host)
				}
				if src := r.Header.Get("X-Amz-Copy-Source"); src != "" && !strings.HasPrefix(src, "bkt/") {
					t.Errorf("%q: copies from %s", raw, src)
				}
			}
			for _, s := range urls {
				u, err := url.Parse(s)
				if err != nil || u.Scheme != "https" || u.Host != style.host || u.User != nil || !strings.HasPrefix(u.Path, style.prefix) {
					t.Errorf("%q: presigned %s (%v)", raw, s, err)
				}
			}
		}
		if accepted < 8 {
			t.Errorf("only %d of the names are keys", accepted)
		}
	}
}

// TestRedirectsNotFollowed: a store that answers with a redirect does not
// choose where RumbuFS connects next.
func TestRedirectsNotFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		w.Header().Set("ETag", `"x"`)
	}))
	defer other.Close()
	for _, status := range []int{301, 302, 303, 307, 308} {
		store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+r.URL.Path, status) //nolint:gosec // the test is about redirects.
		}))
		d, err := newDriver(Config{
			Endpoint: store.URL, Region: "eu-west-1", Bucket: "bkt", PathStyle: true, AccessKeyID: "AKID", SecretAccessKey: "SECRET",
		}, noRetry)
		if err != nil {
			t.Fatal(err)
		}
		k, err := key.Parse("a")
		if err != nil {
			t.Fatal(err)
		}
		everyCall(t, d, k)
		if o, err := d.Get(context.Background(), k, backend.GetOptions{}); err == nil {
			_ = o.Body.Close()
			t.Errorf("%d: a redirect was served as an object", status)
		}
		store.Close()
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("%d requests followed a redirect", n)
	}
}
