// Spike S5: bounded memory for unknown-length (chunked) request bodies.
//
// One binary, three modes. "run" is the tiny proxy: it listens on loopback,
// starts a client child process (mode "client") that sends chunked PUT bodies
// generated from a deterministic PRNG (never held in memory, never on disk),
// handles each request with the case under test (M1, M1b, M2, M3, M4), reads
// the cgroup peak, then verifies and deletes the objects. Throwaway; no tests.
package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"golang.org/x/sync/semaphore"

	"github.com/oluwatobiiloba/rumbu/spikes/harness"
)

const (
	mib      = 1 << 20
	partSize = 8 * mib
	budget   = 64 * mib
)

type upload struct {
	Key    string `json:"key"`
	Size   int64  `json:"size"`
	Seed   uint64 `json:"seed"`
	Drop   bool   `json:"drop,omitempty"`
	Status int    `json:"status"`
	Body   string `json:"body,omitempty"`
	MD5    string `json:"md5,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

type serverResult struct {
	Parts int    `json:"parts"`
	ETag  string `json:"etag"`
}

func main() {
	mode := flag.String("mode", "run", "run|client")
	caseID := flag.String("case", "M3", "M1|M1b|M2|M3|M4")
	target := flag.String("target", "garage", "garage|seaweedfs|aws|r2")
	load := flag.String("load", "single", "single (1x1GiB) | four (4x256MiB)")
	addr := flag.String("addr", "", "client: proxy address")
	flag.Parse()
	switch *mode {
	case "client":
		clientMain(*addr, *load)
	default:
		runMain(*caseID, *target, *load)
	}
}

// ---------- body generator ----------

type prngReader struct {
	r    *rand.ChaCha8
	left int64
}

func newPRNG(seed uint64, n int64) *prngReader {
	var s [32]byte
	for i := 0; i < 8; i++ {
		s[i] = byte(seed >> (8 * i))
	}
	return &prngReader{r: rand.NewChaCha8(s), left: n}
}

func (p *prngReader) Read(b []byte) (int, error) {
	if p.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(b)) > p.left {
		b = b[:p.left]
	}
	_, _ = p.r.Read(b)
	p.left -= int64(len(b))
	return len(b), nil
}

// dropReader turns the end of the stream into a hard error, so net/http aborts
// the request and closes the connection without sending the final chunk.
type dropReader struct{ r io.Reader }

func (d *dropReader) Read(b []byte) (int, error) {
	n, err := d.r.Read(b)
	if errors.Is(err, io.EOF) {
		return n, errors.New("client dropped the connection")
	}
	return n, err
}

// ---------- client ----------

func loadPlan(load string) []upload {
	switch load {
	case "single":
		return []upload{{Key: "one", Size: 1024 * mib, Seed: 1}}
	case "abort":
		// Declared as a 20 MiB body, but the client breaks the connection when
		// the generator runs dry (Drop), instead of ending the chunked body.
		return []upload{{Key: "ab", Size: 20 * mib, Seed: 7, Drop: true}}
	case "sixteen":
		var out []upload
		for i := 0; i < 16; i++ {
			out = append(out, upload{Key: "s" + strconv.Itoa(i), Size: 64 * mib, Seed: uint64(30 + i)})
		}
		return out
	default:
		var out []upload
		for i := 0; i < 4; i++ {
			out = append(out, upload{Key: "q" + strconv.Itoa(i), Size: 256 * mib, Seed: uint64(10 + i)})
		}
		return out
	}
}

func clientMain(addr, load string) {
	plan := loadPlan(load)
	var wg sync.WaitGroup
	for i := range plan {
		wg.Add(1)
		go func(u *upload) {
			defer wg.Done()
			m5, s256 := md5.New(), sha256.New()
			var src io.Reader = newPRNG(u.Seed, u.Size)
			if u.Drop {
				src = &dropReader{r: src}
			}
			body := io.TeeReader(src, io.MultiWriter(m5, s256))
			// Hide the concrete type so net/http cannot learn the length: chunked.
			req, _ := http.NewRequest(http.MethodPut, "http://"+addr+"/"+os.Getenv("S5_PREFIX")+u.Key, struct{ io.Reader }{body})
			req.ContentLength = -1
			req.Header.Set("X-Upload-Length", strconv.FormatInt(u.Size, 10))
			resp, err := (&http.Client{}).Do(req)
			if err != nil {
				u.Body = "client error: " + err.Error()
				return
			}
			defer func() { _ = resp.Body.Close() }()
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			u.Status, u.Body = resp.StatusCode, string(b)
			u.MD5, u.SHA256 = hex.EncodeToString(m5.Sum(nil)), hex.EncodeToString(s256.Sum(nil))
		}(&plan[i])
	}
	wg.Wait()
	_ = json.NewEncoder(os.Stdout).Encode(plan)
}

// ---------- proxy ----------

type env struct {
	client *s3.Client
	bucket string
}

func newEnv(target string) env {
	p := "RUMBU_COMPAT_" + strings.ToUpper(target) + "_"
	if os.Getenv(p+"ENDPOINT") == "" { // real providers (aws, r2) use SPIKE_<P>_*
		p = "SPIKE_" + strings.ToUpper(target) + "_"
	}
	ak, sk := os.Getenv(p+"ACCESS_KEY"), os.Getenv(p+"SECRET_KEY")
	harness.RegisterSecret(ak)
	harness.RegisterSecret(sk)
	endpoint := os.Getenv(p + "ENDPOINT")
	if h := os.Getenv("S5_HOST"); h != "" {
		endpoint = strings.Replace(endpoint, "127.0.0.1", h, 1)
	}
	c := s3.New(s3.Options{
		BaseEndpoint:               aws.String(endpoint),
		Region:                     os.Getenv(p + "REGION"),
		Credentials:                credentials.NewStaticCredentialsProvider(ak, sk, ""),
		HTTPClient:                 &http.Client{Timeout: 25 * time.Minute}, // fail instead of hanging on a real provider
		UsePathStyle:               true,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
	return env{client: c, bucket: os.Getenv(p + "BUCKET")}
}

// opaque hides Seeker/Len so the SDK sees a plain stream.
type opaque struct{ io.Reader }

func (e env) handler(caseID string, hlog *handlerLog) http.Handler {
	caseID = strings.SplitN(caseID, "-", 2)[0]
	sem := semaphore.NewWeighted(budget)
	pool := &bufPool{}
	tm := transfermanager.New(e.client, func(o *transfermanager.Options) {
		o.PartSizeBytes = partSize
		o.Concurrency = 2
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/")
		ctx := context.Background()
		var res serverResult
		var err error
		switch caseID {
		case "M1":
			_, err = e.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &e.bucket, Key: &key, Body: opaque{r.Body}})
			res.Parts = 1
		case "M1b":
			_, err = e.client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: &e.bucket, Key: &key, Body: opaque{r.Body}, ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
			}, s3.WithAPIOptions(v4.SwapComputePayloadSHA256ForUnsignedPayloadMiddleware))
			res.Parts = 1
		case "M2":
			n, perr := strconv.ParseInt(r.Header.Get("X-Upload-Length"), 10, 64)
			if perr != nil {
				err = perr
				break
			}
			_, err = e.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &e.bucket, Key: &key, Body: opaque{r.Body}, ContentLength: aws.Int64(n)})
			res.Parts = 1
		case "M3":
			res.Parts, err = e.multipart(r.Context(), key, r.Body, sem, pool)
		case "M4":
			_, err = tm.UploadObject(ctx, &transfermanager.UploadObjectInput{Bucket: &e.bucket, Key: &key, Body: opaque{r.Body}})
		}
		if err != nil {
			msg := harness.Redact(err.Error())
			hlog.add(fmt.Sprintf("%s: 502 %s (parts started %d)", key, msg, res.Parts))
			http.Error(w, msg, http.StatusBadGateway)
			return
		}
		hlog.add(fmt.Sprintf("%s: 200 parts %d", key, res.Parts))
		_ = json.NewEncoder(w).Encode(res)
	})
}

type handlerLog struct {
	mu    sync.Mutex
	lines []string
}

func (h *handlerLog) add(s string) { h.mu.Lock(); h.lines = append(h.lines, s); h.mu.Unlock() }
func (h *handlerLog) snapshot() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.lines...)
}

type bufPool struct {
	mu   sync.Mutex
	free [][]byte
}

func (p *bufPool) get() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := len(p.free); n > 0 {
		b := p.free[n-1]
		p.free = p.free[:n-1]
		return b
	}
	return make([]byte, partSize)
}

func (p *bufPool) put(b []byte) {
	p.mu.Lock()
	p.free = append(p.free, b[:cap(b)])
	p.mu.Unlock()
}

// multipart is the hand-rolled path: 8 MiB buffers, each acquired from a
// shared 64 MiB semaphore, at most two parts in flight per upload.
func (e env) multipart(ctx context.Context, key string, body io.Reader, sem *semaphore.Weighted, pool *bufPool) (int, error) {
	cmu, err := e.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: &e.bucket, Key: &key})
	if err != nil {
		return 0, err
	}
	abort := func() {
		_, _ = e.client.AbortMultipartUpload(context.Background(), &s3.AbortMultipartUploadInput{Bucket: &e.bucket, Key: &key, UploadId: cmu.UploadId})
	}
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		parts    []types.CompletedPart
		firstErr error
		inflight = make(chan struct{}, 2)
	)
	setErr := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}
	failed := func() bool { mu.Lock(); defer mu.Unlock(); return firstErr != nil }
	n := 0
	for !failed() {
		inflight <- struct{}{}
		if err := sem.Acquire(ctx, partSize); err != nil {
			setErr(err)
			break
		}
		buf := pool.get()
		got, rerr := readFill(body, buf)
		// io.EOF means the body ended cleanly. Anything else, including
		// io.ErrUnexpectedEOF from a dropped chunked request, is a broken body.
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			pool.put(buf)
			sem.Release(partSize)
			<-inflight
			setErr(fmt.Errorf("request body broke after %d parts: %w", n, rerr))
			break
		}
		if got == 0 {
			pool.put(buf)
			sem.Release(partSize)
			<-inflight
			break
		}
		n++
		num := int32(n)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { pool.put(buf); sem.Release(partSize); <-inflight }()
			out, err := e.client.UploadPart(ctx, &s3.UploadPartInput{
				Bucket: &e.bucket, Key: &key, UploadId: cmu.UploadId, PartNumber: aws.Int32(num),
				Body: bytes.NewReader(buf[:got]),
			})
			if err != nil {
				setErr(err)
				return
			}
			mu.Lock()
			parts = append(parts, types.CompletedPart{ETag: out.ETag, PartNumber: aws.Int32(num)})
			mu.Unlock()
		}()
		if rerr != nil { // clean EOF: short final part
			break
		}
	}
	wg.Wait()
	if firstErr != nil {
		abort()
		return n, firstErr
	}
	// sort by part number
	for i := range parts {
		for j := i + 1; j < len(parts); j++ {
			if *parts[j].PartNumber < *parts[i].PartNumber {
				parts[i], parts[j] = parts[j], parts[i]
			}
		}
	}
	_, err = e.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: &e.bucket, Key: &key, UploadId: cmu.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	})
	if err != nil {
		abort()
	}
	return n, err
}

// readFill reads until buf is full or the reader returns an error. Unlike
// io.ReadFull it returns the reader's own error unchanged, so a clean io.EOF
// and a broken body (io.ErrUnexpectedEOF from net/http) stay distinguishable.
func readFill(r io.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

type cell struct {
	Case, Target, Load string
	OK                 bool
	Outcome            string
	WallSec            float64
	CgroupPeakMiB      float64
	ProxyMaxRSSMiB     float64
	ClientMaxRSSMiB    float64
	NumGC              uint32
	GCCPUFraction      float64
	PartsPerUpload     []int
	Uploads            []string
	HandlerLog         []string
	AbortCheck         []string
}

func readCgroup(name string) float64 {
	b, err := os.ReadFile("/sys/fs/cgroup/" + name)
	if err != nil {
		return -1
	}
	v, _ := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
	return v / mib
}

func runMain(caseID, target, load string) {
	e := newEnv(target)
	ctx := context.Background()
	prefix := harness.Prefix("s5") + caseID + "-" + load + "/"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatal(err)
	}
	hlog := &handlerLog{}
	srv := &http.Server{Handler: e.handler(caseID, hlog)}
	go func() { _ = srv.Serve(ln) }()

	start := time.Now()
	cmd := exec.Command(os.Args[0], "-mode", "client", "-addr", ln.Addr().String(), "-load", load)
	cmd.Env = append(os.Environ(), "S5_PREFIX="+prefix, "GOMEMLIMIT=")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	wall := time.Since(start)
	if err != nil {
		fatal(err)
	}
	peak := readCgroup("memory.peak") // before verification so only the upload counts
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	crus := cmd.ProcessState.SysUsage().(*syscall.Rusage)

	var ups []upload
	if err := json.Unmarshal(out, &ups); err != nil {
		fatal(err)
	}
	c := cell{Case: caseID, Target: target, Load: load, OK: true, WallSec: wall.Seconds(), CgroupPeakMiB: peak,
		ProxyMaxRSSMiB: float64(ru.Maxrss) / 1024, ClientMaxRSSMiB: float64(crus.Maxrss) / 1024,
		NumGC: ms.NumGC, GCCPUFraction: ms.GCCPUFraction}

	errTexts := map[string]bool{}
	if load == "abort" {
		abortCheck(ctx, e, prefix, ups, hlog, &c)
		ups = nil
	}
	for _, u := range ups {
		if u.Status != 200 {
			c.OK = false
			t := strings.TrimSpace(u.Body)
			errTexts[t] = true
			c.Uploads = append(c.Uploads, fmt.Sprintf("%s: HTTP %d", u.Key, u.Status))
			continue
		}
		var sr serverResult
		_ = json.Unmarshal([]byte(u.Body), &sr)
		key := prefix + u.Key
		msg, ok, parts := verify(ctx, e, key, u)
		c.PartsPerUpload = append(c.PartsPerUpload, parts)
		c.Uploads = append(c.Uploads, fmt.Sprintf("%s: %s (server parts %d)", u.Key, msg, sr.Parts))
		if !ok {
			c.OK = false
		}
	}
	for t := range errTexts {
		c.Outcome += t + " "
	}
	c.HandlerLog = hlog.snapshot()
	cleanup(ctx, e, prefix)
	c.Outcome = strings.TrimSpace(c.Outcome)

	b, _ := json.MarshalIndent(c, "", "  ")
	fmt.Println(harness.Redact(string(b)))
	_ = srv.Close()
}

// verify checks size, ETag and a streamed SHA-256 of the stored object.
func verify(ctx context.Context, e env, key string, u upload) (string, bool, int) {
	h, err := e.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &e.bucket, Key: &key})
	if err != nil {
		return "HEAD failed: " + err.Error(), false, 0
	}
	etag := strings.Trim(aws.ToString(h.ETag), `"`)
	parts := 1
	if i := strings.LastIndexByte(etag, '-'); i >= 0 {
		parts, _ = strconv.Atoi(etag[i+1:])
	}
	size := aws.ToInt64(h.ContentLength)
	if size != u.Size {
		return fmt.Sprintf("TRUNCATED/WRONG SIZE %d != %d", size, u.Size), false, parts
	}
	if !strings.Contains(etag, "-") && !strings.EqualFold(etag, u.MD5) {
		return "ETAG MISMATCH", false, parts
	}
	g, err := e.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &e.bucket, Key: &key})
	if err != nil {
		return "GET failed: " + err.Error(), false, parts
	}
	defer func() { _ = g.Body.Close() }()
	var hs hash.Hash = sha256.New()
	if _, err := io.Copy(hs, g.Body); err != nil {
		return "GET read failed: " + err.Error(), false, parts
	}
	if hex.EncodeToString(hs.Sum(nil)) != u.SHA256 {
		return "CONTENT SHA256 MISMATCH", false, parts
	}
	return fmt.Sprintf("size %d ok, sha256 ok, etag %s", size, etag), true, parts
}

// abortCheck: the proxy must have answered with an error, no object may exist
// under the key, and no multipart upload may be left under the prefix. Runs
// before cleanup so cleanup cannot hide a leak.
func abortCheck(ctx context.Context, e env, prefix string, ups []upload, hlog *handlerLog, c *cell) {
	c.OK = true
	for i := 0; i < 300 && len(hlog.snapshot()) == 0; i++ {
		time.Sleep(100 * time.Millisecond)
	}
	lines := hlog.snapshot()
	if len(lines) == 0 {
		c.OK = false
		c.AbortCheck = append(c.AbortCheck, "proxy handler never finished within 30 s")
	}
	for _, l := range lines {
		if !strings.Contains(l, ": 502 ") {
			c.OK = false
			c.AbortCheck = append(c.AbortCheck, "handler did not return an error status: "+l)
		}
	}
	for _, u := range ups {
		c.AbortCheck = append(c.AbortCheck, fmt.Sprintf("client saw: status %d, body %q", u.Status, u.Body))
		key := prefix + u.Key
		_, err := e.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &e.bucket, Key: &key})
		var nf *types.NotFound
		switch {
		case err == nil:
			c.OK = false
			c.AbortCheck = append(c.AbortCheck, "HeadObject FOUND an object (truncated upload was completed)")
		case errors.As(err, &nf):
			c.AbortCheck = append(c.AbortCheck, "HeadObject: not found (expected)")
		default:
			c.AbortCheck = append(c.AbortCheck, "HeadObject: "+err.Error()+" (treated as not found only if 404)")
			if !strings.Contains(err.Error(), "StatusCode: 404") {
				c.OK = false
			}
		}
	}
	mu, err := e.client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: &e.bucket, Prefix: &prefix})
	if err != nil {
		c.OK = false
		c.AbortCheck = append(c.AbortCheck, "ListMultipartUploads failed: "+err.Error())
		return
	}
	c.AbortCheck = append(c.AbortCheck, fmt.Sprintf("ListMultipartUploads under prefix: %d in progress", len(mu.Uploads)))
	if len(mu.Uploads) != 0 {
		c.OK = false
	}
}

func cleanup(ctx context.Context, e env, prefix string) {
	lo, err := e.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &e.bucket, Prefix: &prefix})
	if err == nil {
		for _, o := range lo.Contents {
			_, _ = e.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &e.bucket, Key: o.Key})
		}
	}
	mu, err := e.client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: &e.bucket, Prefix: &prefix})
	if err == nil {
		for _, u := range mu.Uploads {
			_, _ = e.client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: &e.bucket, Key: u.Key, UploadId: u.UploadId})
		}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, harness.Redact(err.Error()))
	os.Exit(1)
}
