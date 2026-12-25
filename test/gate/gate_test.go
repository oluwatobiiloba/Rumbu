//go:build gate

// Package gate holds the Phase 1 memory gate. It streams several GiB through a running RumbuFS
// container (limited to 128 MiB by run.sh) and checks every byte with a streaming SHA-256.
// Case names follow ADR 0013 section 6.
package gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const mib = 1 << 20

// contendedAttempts bounds whole-upload retries after 503 budget_exhausted in the one case that
// exceeds the 64 MiB budget (16 x 64 MiB, ADR 0013: uploads "share it by waiting"). Each retry
// first waits for the server's Retry-After. Six attempts leave five waits of about 1 s each; the
// 16 uploads need only 2 x 8 MiB each in flight over a 64 MiB budget, so contention clears in
// seconds. Every other case allows exactly one attempt: any 503 there fails the gate.
const contendedAttempts = 6

type caseResult struct {
	Name    string  `json:"name"`
	Seconds float64 `json:"seconds"`
	Bytes   int64   `json:"bytes"`
	Uploads int     `json:"uploads"`
	Retries int     `json:"retries_after_503"`
	Passed  bool    `json:"passed"`
}

var (
	resMu   sync.Mutex
	results []caseResult
)

func record(r caseResult) {
	resMu.Lock()
	defer resMu.Unlock()
	results = append(results, r)
}

func TestMain(m *testing.M) {
	code := m.Run()
	out := os.Getenv("GATE_OUT")
	if out == "" {
		out = "test/gate/out"
	}
	if err := os.MkdirAll(out, 0o750); err == nil { //nolint:gosec // out is the operator's GATE_OUT, not request data
		b, _ := json.Marshal(results)
		_ = os.WriteFile(filepath.Join(out, "gate-cases.json"), b, 0o600) //nolint:gosec // same
	}
	os.Exit(code)
}

func getenv(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Fatalf("%s is not set (run test/gate/run.sh)", name)
	}
	return v
}

type client struct {
	base, key string
	http      *http.Client
}

func newClient(t *testing.T) *client {
	t.Helper()
	return &client{base: getenv(t, "RUMBUFS_GATE_URL"), key: getenv(t, "RUMBUFS_GATE_API_KEY"), http: &http.Client{}}
}

func (c *client) url(k string) string { return c.base + "/v1/stores/files/objects/" + k }

// prng is a deterministic, replayable body: the same seed always yields the same bytes.
type prng struct {
	r    *rand.ChaCha8
	left int64
}

func newPRNG(seed byte, size int64) *prng {
	var s [32]byte
	s[0] = seed
	return &prng{r: rand.NewChaCha8(s), left: size}
}

func (p *prng) Read(b []byte) (int, error) {
	if p.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(b)) > p.left {
		b = b[:p.left]
	}
	n, _ := p.r.Read(b)
	p.left -= int64(n)
	return n, nil
}

func seedHash(seed byte, size int64) string {
	h := sha256.New()
	_, _ = io.Copy(h, newPRNG(seed, size))
	return hex.EncodeToString(h.Sum(nil))
}

// put streams size bytes with no Content-Length (chunked, so an unknown-length upload). On 503
// it waits for Retry-After and retries the whole upload, up to attempts tries in total. It
// returns the number of retries used.
func (c *client) put(ctx context.Context, k string, seed byte, size int64, attempts int) (int, error) {
	for attempt := 0; attempt < attempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.url(k), io.NopCloser(newPRNG(seed, size)))
		if err != nil {
			return attempt, err
		}
		req.ContentLength = -1
		req.Header.Set("Authorization", "Bearer "+c.key)
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := c.http.Do(req)
		if err != nil {
			return attempt, fmt.Errorf("PUT: %w", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK, http.StatusCreated, http.StatusNoContent:
			return attempt, nil
		case http.StatusServiceUnavailable:
			if attempt == attempts-1 {
				return attempt, fmt.Errorf("PUT 503 (attempt %d of %d), no retry left", attempt+1, attempts)
			}
			wait := time.Second
			if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
				wait = time.Duration(secs) * time.Second
			}
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return attempt, ctx.Err()
			}
		default:
			return attempt, fmt.Errorf("PUT status %d", resp.StatusCode)
		}
	}
	return attempts, errors.New("PUT failed")
}

// verify streams the object back and compares its SHA-256 and length.
func (c *client) verify(ctx context.Context, k string, seed byte, size int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(k), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("GET: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET status %d", resp.StatusCode)
	}
	h := sha256.New()
	n, err := io.Copy(h, resp.Body)
	if err != nil {
		return fmt.Errorf("GET body: %w", err)
	}
	if n != size {
		return fmt.Errorf("GET length %d, want %d", n, size)
	}
	if got, want := hex.EncodeToString(h.Sum(nil)), seedHash(seed, size); got != want {
		return fmt.Errorf("GET sha256 %s, want %s", got, want)
	}
	return nil
}

func (c *client) delete(ctx context.Context, k string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url(k), nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	if resp, err := c.http.Do(req); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

func (c *client) status(ctx context.Context, k string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(k), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// runUploads uploads n objects of size bytes concurrently, then verifies each one.
func runUploads(t *testing.T, name string, n int, size int64, attempts int) {
	t.Helper()
	c := newClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()
	keys := make([]string, n)
	for i := range keys {
		keys[i] = fmt.Sprintf("gate/%s-%d", name, i)
	}
	t.Cleanup(func() {
		bg, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		for _, k := range keys {
			c.delete(bg, k)
		}
	})

	start := time.Now()
	var wg sync.WaitGroup
	errs := make([]error, n)
	retries := make([]int, n)
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := c.put(ctx, keys[i], byte(i+1), size, attempts) //nolint:gosec // n <= 16
			retries[i] = r
			errs[i] = err
		}()
	}
	wg.Wait()
	total := 0
	for i, err := range errs {
		total += retries[i]
		if err != nil {
			t.Errorf("upload %d: %v", i, err)
		}
	}
	res := caseResult{Name: name, Uploads: n, Bytes: int64(n) * size, Retries: total}
	if !t.Failed() {
		for i, k := range keys {
			seed := byte(i + 1) //nolint:gosec // n <= 16
			if err := c.verify(ctx, k, seed, size); err != nil {
				t.Errorf("verify %d: %v", i, err)
			}
		}
	}
	res.Seconds = time.Since(start).Seconds()
	res.Passed = !t.Failed()
	record(res)
	t.Logf("%s: %d x %d MiB in %.1fs, %d retries after 503", name, n, size/mib, res.Seconds, total)
}

func TestS5MP1GiB(t *testing.T)     { runUploads(t, "TestS5MP1GiB", 1, 1024*mib, 1) }
func TestS5MP4x256MiB(t *testing.T) { runUploads(t, "TestS5MP4x256MiB", 4, 256*mib, 1) }
func TestS5MP16x64MiB(t *testing.T) { runUploads(t, "TestS5MP16x64MiB", 16, 64*mib, contendedAttempts) }

// cutReader yields size bytes of PRNG data, then blocks until ctx ends. The test cancels ctx once
// it has seen the multipart upload open, which is how a client that drops mid-upload looks to the
// server. left reports the bytes not yet delivered; 0 proves the cut point was reached.
type cutReader struct {
	src  io.Reader
	ctx  context.Context
	left atomic.Int64
}

func (r *cutReader) Read(b []byte) (int, error) {
	left := r.left.Load()
	if left <= 0 {
		<-r.ctx.Done()
		return 0, r.ctx.Err()
	}
	if int64(len(b)) > left {
		b = b[:left]
	}
	n, err := r.src.Read(b)
	r.left.Add(-int64(n))
	return n, err
}

func garageClient(t *testing.T) (*s3.Client, string) {
	t.Helper()
	return s3.New(s3.Options{
		BaseEndpoint: aws.String(getenv(t, "RUMBUFS_COMPAT_GARAGE_ENDPOINT")),
		Region:       getenv(t, "RUMBUFS_COMPAT_GARAGE_REGION"),
		Credentials: credentials.NewStaticCredentialsProvider(
			getenv(t, "RUMBUFS_COMPAT_GARAGE_ACCESS_KEY"), getenv(t, "RUMBUFS_COMPAT_GARAGE_SECRET_KEY"), ""),
		UsePathStyle:               true,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}), getenv(t, "RUMBUFS_COMPAT_GARAGE_BUCKET")
}

// TestS5Abort: the client drops at 300 MiB. It proves that (1) the cut point was reached, (2) the
// client error is context.Canceled, (3) a multipart upload was open before the drop, and then that
// (4) Garage holds no object (SDK HeadObject NotFound), (5) RumbuFS answers GET 404 and (6) no
// multipart upload is left for the key.
func TestS5Abort(t *testing.T) {
	c := newClient(t)
	sdk, bucket := garageClient(t)
	const k = "gate/TestS5Abort-0"
	start := time.Now()
	res := caseResult{Name: "TestS5Abort", Uploads: 1, Bytes: 300 * mib}
	defer func() {
		res.Seconds = time.Since(start).Seconds()
		res.Passed = !t.Failed()
		record(res)
	}()
	t.Cleanup(func() {
		bg, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		c.delete(bg, k)
	})
	// list never touches t: the poller goroutine below calls it, and only the test goroutine may
	// call t.Fatalf.
	list := func() ([]types.MultipartUpload, error) {
		out, err := sdk.ListMultipartUploads(context.Background(), &s3.ListMultipartUploadsInput{
			Bucket: aws.String(bucket), Prefix: aws.String(k),
		})
		if err != nil {
			return nil, fmt.Errorf("ListMultipartUploads: %w", err)
		}
		return out.Uploads, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := &cutReader{src: newPRNG(9, 1024*mib), ctx: ctx}
	body.left.Store(300 * mib)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.url(k), io.NopCloser(body))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Content-Type", "application/octet-stream")

	// Drop only once all 300 MiB went out and a multipart upload is open for the key. A list error
	// is sent on the channel and cancels the request, so the test fails at once instead of
	// waiting out the PUT.
	seen := make(chan error, 1)
	go func() {
		deadline := time.Now().Add(2 * time.Minute)
		for time.Now().Before(deadline) {
			if body.left.Load() == 0 {
				ups, err := list()
				if err != nil {
					seen <- err
					cancel()
					return
				}
				if len(ups) > 0 {
					seen <- nil
					cancel()
					return
				}
			}
			time.Sleep(200 * time.Millisecond)
		}
		seen <- errors.New("no open multipart upload seen after the 300 MiB cut")
		cancel()
	}()

	resp, err := c.http.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("PUT unexpectedly completed with status %d", resp.StatusCode)
	}
	if serr := <-seen; serr != nil {
		t.Fatal(serr)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("PUT error is not context.Canceled: %v", err)
	}
	if left := body.left.Load(); left != 0 {
		t.Fatalf("cut point not reached: %d bytes left of 300 MiB", left)
	}

	// The server aborts the multipart upload within its 30 s abort deadline; poll for it.
	deadline := time.Now().Add(90 * time.Second)
	for {
		ups, err := list()
		if err != nil {
			t.Fatal(err)
		}
		if len(ups) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d multipart upload(s) still open for the key after 90s", len(ups))
		}
		time.Sleep(time.Second)
	}
	_, herr := sdk.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String(k)})
	var nf *types.NotFound
	if !errors.As(herr, &nf) {
		t.Fatalf("Garage HeadObject after abort: want NotFound, got %v", herr)
	}
	code, err := c.status(context.Background(), k)
	if err != nil {
		t.Fatal(err)
	}
	if code != http.StatusNotFound {
		t.Fatalf("GET after abort: status %d, want 404", code)
	}
	t.Logf("abort proven in %.1fs", time.Since(start).Seconds())
}
