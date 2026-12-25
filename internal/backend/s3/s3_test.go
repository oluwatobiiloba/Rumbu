package s3

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

const (
	testBucket = "bkt-unit-test"
	testKeyID  = "TESTKEYID0000000001"
)

// noRetry keeps failing requests fast; production keeps the SDK defaults.
func noRetry(o *awss3.Options) { o.Retryer = aws.NopRetryer{} }

func newTestDriver(t *testing.T, endpoint string) *Driver {
	t.Helper()
	d, err := newDriver(Config{
		Endpoint: endpoint, Region: "us-east-1", Bucket: testBucket, PathStyle: true,
		AccessKeyID: testKeyID, SecretAccessKey: "fakefakefakefakefakefakefakefakefakefake",
	}, noRetry)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func mustKey(t *testing.T, s string) key.Key {
	t.Helper()
	k, err := key.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func xmlErr(code string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><Error><Code>` + code + `</Code><Message>m</Message></Error>`
}

func TestErrorMapping(t *testing.T) {
	rows := []struct {
		name   string
		op     string // get or head
		status int
		body   string
		header map[string]string
		kind   error
		cause  string // exact Cause when non-empty
	}{
		{"404 NoSuchKey", "get", 404, xmlErr("NoSuchKey"), nil, backend.ErrNotFound, "NoSuchKey"},
		{"404 NotFound head", "head", 404, "", nil, backend.ErrNotFound, "NotFound"},
		{"304", "get", 304, "", map[string]string{"ETag": `"abc"`}, backend.ErrNotModified, ""},
		{"412", "get", 412, xmlErr("PreconditionFailed"), nil, backend.ErrPreconditionFailed, "PreconditionFailed"},
		{"416", "get", 416, xmlErr("InvalidRange"), nil, backend.ErrRangeNotSatisfiable, "InvalidRange"},
		{"InvalidRange code", "get", 400, xmlErr("InvalidRange"), nil, backend.ErrRangeNotSatisfiable, "InvalidRange"},
		{"500", "get", 500, xmlErr("InternalError"), nil, backend.ErrUnavailable, "InternalError"},
		{"503", "head", 503, "", nil, backend.ErrUnavailable, ""},
		{"401", "get", 401, xmlErr("InvalidAccessKeyId"), nil, backend.ErrUnavailable, "InvalidAccessKeyId"},
		{"403", "get", 403, xmlErr("AccessDenied"), nil, backend.ErrUnavailable, "AccessDenied"},
		{"other 400", "get", 400, xmlErr("InvalidArgument"), nil, backend.ErrBackend, "InvalidArgument"},
		{"404 NoSuchBucket", "get", 404, xmlErr("NoSuchBucket"), nil, backend.ErrBackend, "NoSuchBucket"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for k, v := range r.header {
					w.Header().Set(k, v)
				}
				w.WriteHeader(r.status)
				_, _ = w.Write([]byte(r.body))
			}))
			defer srv.Close()
			d := newTestDriver(t, srv.URL)
			k := mustKey(t, "dir/object-1")
			var err error
			if r.op == "head" {
				_, err = d.Head(context.Background(), k, backend.Conditions{})
			} else {
				_, err = d.Get(context.Background(), k, backend.GetOptions{})
			}
			var be *backend.Error
			if !errors.As(err, &be) {
				t.Fatalf("err = %v (%T), want *backend.Error", err, err)
			}
			if !errors.Is(err, r.kind) {
				t.Fatalf("kind = %v, want %v (cause %q)", be.Kind, r.kind, be.Cause)
			}
			if r.cause != "" && be.Cause != r.cause {
				t.Errorf("Cause = %q, want %q", be.Cause, r.cause)
			}
			for _, leak := range []string{testBucket, "object-1", srv.URL} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error %q leaks %q", err, leak)
				}
			}
		})
	}
}

func TestErrorMappingTimeoutAndNetwork(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { <-release }))
		defer srv.Close()
		defer close(release)
		d := newTestDriver(t, srv.URL)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		_, err := d.Head(ctx, mustKey(t, "a"), backend.Conditions{})
		if !errors.Is(err, backend.ErrUnavailable) {
			t.Fatalf("err = %v, want ErrUnavailable", err)
		}
	})
	t.Run("network", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL
		srv.Close()
		d := newTestDriver(t, url)
		_, err := d.Head(context.Background(), mustKey(t, "a"), backend.Conditions{})
		if !errors.Is(err, backend.ErrUnavailable) {
			t.Fatalf("err = %v, want ErrUnavailable", err)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		defer srv.Close()
		d := newTestDriver(t, srv.URL)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := d.Head(ctx, mustKey(t, "a"), backend.Conditions{})
		var be *backend.Error
		if !errors.As(err, &be) || !errors.Is(be.Kind, backend.ErrUnavailable) || be.Cause != "context canceled" {
			t.Fatalf("err = %v, want ErrUnavailable with cause context canceled", err)
		}
	})
}

func TestNotModifiedCarriesETag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"0123abcd"`)
		w.WriteHeader(http.StatusNotModified)
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	for _, name := range []string{"get", "head"} {
		var err error
		if name == "get" {
			_, err = d.Get(context.Background(), mustKey(t, "a"), backend.GetOptions{})
		} else {
			_, err = d.Head(context.Background(), mustKey(t, "a"), backend.Conditions{})
		}
		var be *backend.Error
		if !errors.As(err, &be) || !errors.Is(be.Kind, backend.ErrNotModified) || be.ETag != `"0123abcd"` {
			t.Errorf("%s: err = %+v, want ErrNotModified with ETag", name, err)
		}
	}
}

func TestErrorStringRedactsURL(t *testing.T) {
	cases := []struct {
		name      string
		endpoint  string
		pathStyle bool
	}{
		{"path style refused port", "http://127.0.0.1:1", true},
		{"virtual-hosted unresolvable host", "http://rumbufs-test.invalid", false},
		{"path style unresolvable host", "http://rumbufs-test.invalid", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, err := newDriver(Config{
				Endpoint: c.endpoint, Region: "us-east-1", Bucket: "bucket-canary-name", PathStyle: c.pathStyle,
				AccessKeyID: testKeyID, SecretAccessKey: "fakefakefakefakefakefakefakefakefakefake",
			}, noRetry)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			_, err = d.Get(context.Background(), mustKey(t, "kyc/canary-7f3a9c2e.pdf"), backend.GetOptions{})
			if !errors.Is(err, backend.ErrUnavailable) {
				t.Fatalf("err = %v, want ErrUnavailable", err)
			}
			if time.Since(start) > 3*time.Second {
				t.Errorf("took %v, want a fast failure", time.Since(start))
			}
			for _, leak := range []string{"canary-7f3a9c2e", "kyc%2F", "kyc/", "bucket-canary-name", "rumbufs-test", "127.0.0.1"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error string %q contains %q", err.Error(), leak)
				}
			}
		})
	}
}

func TestNoAWSEnvRead(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAENVSENTINEL000000")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "envsentinelsecretenvsentinelsecret")
	t.Setenv("AWS_SESSION_TOKEN", "envsentineltoken")
	t.Setenv("AWS_REGION", "eu-west-9")
	var mu sync.Mutex
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("ETag", `"e"`)
		w.Header().Set("Content-Length", "0")
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	if _, err := d.Head(context.Background(), mustKey(t, "a"), backend.Conditions{}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(auth, "Credential="+testKeyID+"/") {
		t.Errorf("request not signed with the configured key id: %q", auth)
	}
	if strings.Contains(auth, "ENVSENTINEL") || strings.Contains(auth, "/eu-west-9/") {
		t.Errorf("AWS environment leaked into the request: %q", auth)
	}
}

func TestMetadataLogicalNames(t *testing.T) {
	var mu sync.Mutex
	var sent http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			mu.Lock()
			sent = r.Header.Clone()
			mu.Unlock()
			_, _ = r.Body.Read(make([]byte, 16))
			w.Header().Set("ETag", `"e"`)
			return
		}
		w.Header().Set("ETag", `"e"`)
		w.Header().Set("Content-Length", "3")
		w.Header().Set("X-Amz-Meta-Rumbufs-V", "1")
		w.Header().Set("X-Amz-Meta-Rumbufs-Visibility", "private")
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	k := mustKey(t, "m")

	info, err := d.Head(context.Background(), k, backend.Conditions{})
	if err != nil {
		t.Fatal(err)
	}
	if info.Metadata["rumbufs-v"] != "1" || info.Metadata["rumbufs-visibility"] != "private" || len(info.Metadata) != 2 {
		t.Errorf("Metadata = %v, want logical lowercase names", info.Metadata)
	}

	_, err = d.Put(context.Background(), k, strings.NewReader("abc"), 3, backend.PutOptions{
		Metadata: map[string]string{"rumbufs-v": "1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if sent.Get("X-Amz-Meta-Rumbufs-V") != "1" {
		t.Errorf("PUT headers lack x-amz-meta-rumbufs-v: %v", sent)
	}
}

func TestGetRangeFillsContentRange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"e"`)
		w.Header().Set("Content-Range", "bytes 10-19/100")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("0123456789"))
	}))
	defer srv.Close()
	d := newTestDriver(t, srv.URL)
	o, err := d.Get(context.Background(), mustKey(t, "r"), backend.GetOptions{Range: "bytes=10-19"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.Body.Close() }()
	if o.Range == nil || *o.Range != (backend.ContentRange{Start: 10, End: 19, Total: 100}) {
		t.Errorf("Range = %+v", o.Range)
	}
	if o.Info.Size != 100 {
		t.Errorf("Info.Size = %d, want the whole size 100", o.Info.Size)
	}
}

func TestEmptyEndpointMeansAWS(t *testing.T) {
	d, err := New(Config{Region: "eu-west-1", Bucket: "bkt", AccessKeyID: "AKIDEXAMPLEVALUE", SecretAccessKey: "SECRETEXAMPLEVALUE"})
	if err != nil || d == nil {
		t.Fatalf("empty endpoint must construct: %v", err)
	}
	if _, err := New(Config{Endpoint: "ftp://x", Region: "r", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s"}); err == nil {
		t.Fatal("a non-http endpoint must still be refused")
	}
	if _, err := New(Config{Region: "", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s"}); err == nil {
		t.Fatal("region is still required")
	}
}

func TestConfigNeverPrintsCredentials(t *testing.T) {
	c := Config{Endpoint: "https://s3.example.com", Region: "r", Bucket: "b", AccessKeyID: "SENTINEL-AKID", SecretAccessKey: "SENTINEL-SECRET"}
	var sb strings.Builder
	lg := slog.New(slog.NewJSONHandler(&sb, nil))
	lg.Info("cfg", "config", c, "ptr", &c)
	outs := []string{
		fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), fmt.Sprintf("%s", c), fmt.Sprintf("%v", &c), fmt.Sprintf("%+v", &c), fmt.Sprintf("%#v", &c), sb.String(),
	}
	for i, o := range outs {
		if strings.Contains(o, "SENTINEL") {
			t.Errorf("output %d leaks a credential: %s", i, o)
		}
	}
	if !strings.Contains(outs[0], "s3.example.com") {
		t.Errorf("redacted form should keep the non-secret fields: %s", outs[0])
	}
}
