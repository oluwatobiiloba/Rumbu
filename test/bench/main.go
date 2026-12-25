//go:build bench

// Command bench records the alpha.1 throughput and latency baseline (overview 7.8): 50 x 1 MiB
// and 5 x 64 MiB PUT and GET, through RumbuFS and directly to Garage with the AWS SDK. It sets no
// threshold; it only writes bench.json. With -compare it compares bench.json files of two images.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

const mib = 1 << 20

type stats struct {
	Ops            int     `json:"ops"`
	Bytes          int64   `json:"bytes"`
	ThroughputMiBs float64 `json:"throughput_mib_s"`
	P50ms          float64 `json:"p50_ms"`
	P99ms          float64 `json:"p99_ms"`
}

type pathResult struct {
	Put stats `json:"put"`
	Get stats `json:"get"`
}

type sizeResult struct {
	Size            string     `json:"size"`
	RumbuFS         pathResult `json:"rumbufs"`
	Direct          pathResult `json:"direct_garage"`
	PutP99OverheadM float64    `json:"put_p99_overhead_ms"`
	GetP99OverheadM float64    `json:"get_p99_overhead_ms"`
}

type report struct {
	Note         string       `json:"note"`
	Results      []sizeResult `json:"results"`
	PeakRSSBytes *float64     `json:"rumbufs_process_max_rss_bytes"`
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}

func env(name string) string {
	v := os.Getenv(name)
	if v == "" {
		must(fmt.Errorf("%s is not set", name))
	}
	return v
}

func summarise(lat []time.Duration, size int64, wall time.Duration) stats {
	s := append([]time.Duration(nil), lat...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	pct := func(p float64) float64 {
		i := int(float64(len(s))*p+0.9999) - 1
		i = max(0, min(i, len(s)-1))
		return float64(s[i]) / float64(time.Millisecond)
	}
	total := size * int64(len(lat))
	return stats{Ops: len(lat), Bytes: total, ThroughputMiBs: float64(total) / mib / wall.Seconds(), P50ms: pct(0.50), P99ms: pct(0.99)}
}

// timed runs n operations and returns their latencies and the wall time.
func timed(n int, op func(i int) error) ([]time.Duration, time.Duration) {
	lat := make([]time.Duration, n)
	start := time.Now()
	for i := range n {
		t := time.Now()
		must(op(i))
		lat[i] = time.Since(t)
	}
	return lat, time.Since(start)
}

// runCompare is `bench -compare old.json[,old2.json...] new.json[,...] -per 3 -max 0.15 -out bench-compare.json`.
// Each side is a comma-separated list of bench.json files, the runs of one container next to each
// other. It exits 1 when the comparison fails.
func runCompare(args []string) {
	fs := flag.NewFlagSet("compare", flag.ExitOnError)
	maxDrop := fs.Float64("max", 0.15, "largest tolerated relative throughput-share drop or RSS growth")
	per := fs.Int("per", 3, "runs per container")
	out := fs.String("out", "bench-compare.json", "where to write the result")
	// The two positional lists come first, so flags after them are parsed from the rest.
	var pos []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos, args = append(pos, args[0]), args[1:]
	}
	must(fs.Parse(args))
	if len(pos) != 2 {
		must(errors.New("usage: bench -compare old.json[,...] new.json[,...] [-per 3] [-max 0.15] [-out bench-compare.json]"))
	}
	load := func(list string) []Run {
		var runs []Run
		for _, f := range strings.Split(list, ",") {
			b, err := os.ReadFile(f) //nolint:gosec // operator-supplied path
			must(err)
			var r Run
			must(json.Unmarshal(b, &r))
			runs = append(runs, r)
		}
		return runs
	}
	res, err := Compare(load(pos[0]), load(pos[1]), *per, *maxDrop)
	must(err)
	b, err := json.MarshalIndent(res, "", "  ")
	must(err)
	must(os.WriteFile(*out, append(b, '\n'), 0o600)) //nolint:gosec // operator-supplied path
	for _, c := range res.Shares {
		fmt.Printf("compare %s %s: share %.3f -> %.3f (drop %+.1f%%) pass=%t\n", c.Size, c.Op, c.OldShare, c.NewShare, c.Drop*100, c.Pass)
	}
	fmt.Printf("compare rss: %.0f -> %.0f bytes, median of the containers (growth %+.1f%%) pass=%t\n", res.RSS.Old, res.RSS.New, res.RSS.Growth*100, res.RSS.Pass)
	fmt.Printf("  peak per container: old %.0f, new %.0f\n", res.RSS.OldPeaks, res.RSS.NewPeaks)
	fmt.Printf("compare pass=%t (max %.2f), written to %s\n", res.Pass, res.Max, *out)
	if !res.Pass {
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-compare" {
		runCompare(os.Args[2:])
		return
	}
	base, key := env("RUMBUFS_GATE_URL"), env("RUMBUFS_GATE_API_KEY")
	out := os.Getenv("GATE_OUT")
	if out == "" {
		out = "test/gate/out"
	}
	sdk := s3.New(s3.Options{
		BaseEndpoint: aws.String(env("RUMBUFS_COMPAT_GARAGE_ENDPOINT")),
		Region:       env("RUMBUFS_COMPAT_GARAGE_REGION"),
		Credentials: credentials.NewStaticCredentialsProvider(
			env("RUMBUFS_COMPAT_GARAGE_ACCESS_KEY"), env("RUMBUFS_COMPAT_GARAGE_SECRET_KEY"), ""),
		UsePathStyle:               true,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
	bucket := env("RUMBUFS_COMPAT_GARAGE_BUCKET")
	ctx := context.Background()
	hc := &http.Client{}

	var seed [32]byte
	seed[0] = 42
	payload := make([]byte, 64*mib)
	_, _ = rand.NewChaCha8(seed).Read(payload)

	rumbufsURL := func(k string) string { return base + "/v1/stores/files/objects/" + k }
	rumbufsPut := func(k string, body []byte) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, rumbufsURL(k), bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/octet-stream")
		return do(hc, req)
	}
	rumbufsGet := func(k string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rumbufsURL(k), nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+key)
		return do(hc, req)
	}
	rumbufsDel := func(k string) {
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, rumbufsURL(k), nil)
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+key)
			_ = do(hc, req)
		}
	}

	rep := report{Note: "baseline only, sequential operations, no threshold in alpha.1"}
	for _, c := range []struct {
		label string
		n     int
		size  int64
	}{{"1MiB", 50, 1 * mib}, {"64MiB", 5, 64 * mib}} {
		body := payload[:c.size]
		rk := func(i int) string { return fmt.Sprintf("bench/rumbufs-%s-%d", c.label, i) }
		dk := func(i int) string { return fmt.Sprintf("bench/direct-%s-%d", c.label, i) }
		var r sizeResult
		r.Size = c.label

		lat, wall := timed(c.n, func(i int) error { return rumbufsPut(rk(i), body) })
		r.RumbuFS.Put = summarise(lat, c.size, wall)
		lat, wall = timed(c.n, func(i int) error { return rumbufsGet(rk(i)) })
		r.RumbuFS.Get = summarise(lat, c.size, wall)
		for i := range c.n {
			rumbufsDel(rk(i))
		}

		lat, wall = timed(c.n, func(i int) error {
			_, err := sdk.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(dk(i)), Body: bytes.NewReader(body)})
			return err
		})
		r.Direct.Put = summarise(lat, c.size, wall)
		lat, wall = timed(c.n, func(i int) error {
			o, err := sdk.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(dk(i))})
			if err != nil {
				return err
			}
			defer func() { _ = o.Body.Close() }()
			_, err = io.Copy(io.Discard, o.Body)
			return err
		})
		r.Direct.Get = summarise(lat, c.size, wall)
		for i := range c.n {
			_, _ = sdk.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String(dk(i))})
		}

		r.PutP99OverheadM = r.RumbuFS.Put.P99ms - r.Direct.Put.P99ms
		r.GetP99OverheadM = r.RumbuFS.Get.P99ms - r.Direct.Get.P99ms
		rep.Results = append(rep.Results, r)
		fmt.Printf("bench %s: rumbufs PUT %.1f MiB/s p99 %.0fms, GET %.1f MiB/s p99 %.0fms; direct PUT %.1f MiB/s, GET %.1f MiB/s\n",
			c.label, r.RumbuFS.Put.ThroughputMiBs, r.RumbuFS.Put.P99ms, r.RumbuFS.Get.ThroughputMiBs, r.RumbuFS.Get.P99ms,
			r.Direct.Put.ThroughputMiBs, r.Direct.Get.ThroughputMiBs)
	}
	rep.PeakRSSBytes = scrapeRSS(ctx, hc, base)

	must(os.MkdirAll(out, 0o750)) //nolint:gosec // out is the operator's GATE_OUT, not request data
	b, err := json.MarshalIndent(rep, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(out, "bench.json"), append(b, '\n'), 0o600)) //nolint:gosec // same
}

func do(hc *http.Client, req *http.Request) error {
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// scrapeRSS reads rumbufs_process_max_rss_bytes from /metrics. The baseline image
// is from before the project was renamed, and says rumbu_ (R232).
func scrapeRSS(ctx context.Context, hc *http.Client, base string) *float64 {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/metrics", nil)
	if err != nil {
		return nil
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if name, v, _ := strings.Cut(sc.Text(), " "); name == "rumbufs_process_max_rss_bytes" || name == "rumbu_process_max_rss_bytes" {
			f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if err == nil {
				return &f
			}
		}
	}
	return nil
}
