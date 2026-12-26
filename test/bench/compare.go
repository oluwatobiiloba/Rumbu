//go:build bench

package main

import (
	"errors"
	"fmt"
	"sort"
)

// Run is one bench.json, as main writes it.
type Run = report

// ShareCheck is one size and op: RumbuFS throughput as a share of the direct throughput, the median
// over the runs of each image.
type ShareCheck struct {
	Size     string  `json:"size"`
	Op       string  `json:"op"`
	OldShare float64 `json:"old_share"`
	NewShare float64 `json:"new_share"`
	Drop     float64 `json:"drop"` // relative: (old-new)/old, negative when the share grew
	Pass     bool    `json:"pass"`
}

// RSSCheck compares the mean over each image's containers of the container's peak
// rumbufs_process_max_rss_bytes. The metric only grows within a container, so the runs of one container
// give one sample, its peak (R156). That peak depends on when the garbage collector runs: fresh
// containers of one image differ by over a third, so one container per image is not enough (R215).
// The mean of a few such peaks moves less by chance than their median (R238).
type RSSCheck struct {
	Old      float64   `json:"old_bytes"`
	New      float64   `json:"new_bytes"`
	Growth   float64   `json:"growth"` // relative: (new-old)/old
	Pass     bool      `json:"pass"`
	OldPeaks []float64 `json:"old_container_peaks_bytes"`
	NewPeaks []float64 `json:"new_container_peaks_bytes"`
}

// P99Report is reported only; it never fails the comparison.
type P99Report struct {
	Size   string  `json:"size"`
	Op     string  `json:"op"`
	OldMs  float64 `json:"old_p99_ms"`
	NewMs  float64 `json:"new_p99_ms"`
	DeltaM float64 `json:"delta_ms"`
}

// Result is the outcome of Compare, written as bench-compare.json.
type Result struct {
	Max    float64      `json:"max"`
	Runs   [2]int       `json:"runs_old_new"`
	Pass   bool         `json:"pass"`
	Shares []ShareCheck `json:"shares"`
	RSS    *RSSCheck    `json:"rss"`
	P99    []P99Report  `json:"p99"`
}

var ops = []string{"put", "get"}

func pick(p pathResult, op string) stats {
	if op == "put" {
		return p.Put
	}
	return p.Get
}

// index maps size to its result and rejects duplicates.
func index(r Run) (map[string]sizeResult, error) {
	m := make(map[string]sizeResult, len(r.Results))
	for _, s := range r.Results {
		if _, dup := m[s.Size]; dup {
			return nil, fmt.Errorf("size %s appears twice in one run", s.Size)
		}
		m[s.Size] = s
	}
	return m, nil
}

// peak returns the largest value in v.
func peak(v []float64) float64 {
	m := v[0]
	for _, x := range v[1:] {
		m = max(m, x)
	}
	return m
}

// peaks returns the largest value of each group of per values.
func peaks(v []float64, per int) []float64 {
	var out []float64
	for ; len(v) >= per; v = v[per:] {
		out = append(out, peak(v[:per]))
	}
	return out
}

func mean(v []float64) float64 {
	var sum float64
	for _, x := range v {
		sum += x
	}
	return sum / float64(len(v))
}

func median(v []float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// side holds, per size and op, the per-run shares and p99s, and the per-run RSS.
type side struct {
	share map[string][]float64
	p99   map[string][]float64
	rss   []float64
	sizes []string
}

func collect(name string, runs []Run, per int) (*side, error) {
	if len(runs) == 0 {
		return nil, fmt.Errorf("no %s runs", name)
	}
	if per < 1 || len(runs)%per != 0 {
		return nil, fmt.Errorf("%d %s runs are not whole containers of %d", len(runs), name, per)
	}
	sd := &side{share: map[string][]float64{}, p99: map[string][]float64{}}
	var first map[string]sizeResult
	for i, r := range runs {
		m, err := index(r)
		if err != nil {
			return nil, fmt.Errorf("%s run %d: %w", name, i+1, err)
		}
		if i == 0 {
			first = m
			for _, s := range r.Results {
				sd.sizes = append(sd.sizes, s.Size)
			}
		} else if len(m) != len(first) {
			return nil, fmt.Errorf("%s run %d has %d sizes, run 1 has %d", name, i+1, len(m), len(first))
		}
		for size := range m {
			if _, ok := first[size]; !ok {
				return nil, fmt.Errorf("%s run %d has size %s that run 1 lacks", name, i+1, size)
			}
		}
		for _, size := range sd.sizes {
			s := m[size]
			for _, op := range ops {
				d := pick(s.Direct, op).ThroughputMiBs
				if d <= 0 {
					return nil, fmt.Errorf("%s run %d: direct %s throughput for %s is %v", name, i+1, op, size, d)
				}
				k := size + "/" + op
				sd.share[k] = append(sd.share[k], pick(s.RumbuFS, op).ThroughputMiBs/d)
				sd.p99[k] = append(sd.p99[k], pick(s.RumbuFS, op).P99ms)
			}
		}
		if r.PeakRSSBytes == nil {
			return nil, fmt.Errorf("%s run %d has no rumbufs_process_max_rss_bytes", name, i+1)
		}
		sd.rss = append(sd.rss, *r.PeakRSSBytes)
	}
	return sd, nil
}

// Compare checks new against old. For each size and op the share is RumbuFS throughput divided by
// direct throughput, taken as the median over the runs of each image. Every per runs in a row come
// from one container. It fails when a share drops by more than limit (relative), or when the mean
// of the containers' peak rumbufs_process_max_rss_bytes grows by more than limit. p99 is reported only.
// A size, or a missing max RSS, on either side is an error.
func Compare(oldRuns, newRuns []Run, per int, limit float64) (Result, error) {
	res := Result{Max: limit, Runs: [2]int{len(oldRuns), len(newRuns)}, Pass: true}
	o, err := collect("old", oldRuns, per)
	if err != nil {
		return res, err
	}
	n, err := collect("new", newRuns, per)
	if err != nil {
		return res, err
	}
	has := func(sizes []string, s string) bool {
		for _, t := range sizes {
			if t == s {
				return true
			}
		}
		return false
	}
	for _, s := range n.sizes {
		if !has(o.sizes, s) {
			return res, fmt.Errorf("size %s is in the new runs only", s)
		}
	}
	for _, s := range o.sizes {
		if !has(n.sizes, s) {
			return res, fmt.Errorf("size %s is in the old runs only", s)
		}
	}
	for _, size := range o.sizes {
		for _, op := range ops {
			k := size + "/" + op
			os, ns := median(o.share[k]), median(n.share[k])
			if os <= 0 {
				return res, fmt.Errorf("the old image moved no bytes: %s %s", op, size)
			}
			drop := (os - ns) / os
			c := ShareCheck{Size: size, Op: op, OldShare: os, NewShare: ns, Drop: drop, Pass: drop <= limit}
			if !c.Pass {
				res.Pass = false
			}
			res.Shares = append(res.Shares, c)
			op99, np99 := median(o.p99[k]), median(n.p99[k])
			res.P99 = append(res.P99, P99Report{Size: size, Op: op, OldMs: op99, NewMs: np99, DeltaM: np99 - op99})
		}
	}
	op, np := peaks(o.rss, per), peaks(n.rss, per)
	or, nr := mean(op), mean(np)
	if or <= 0 {
		return res, errors.New("old rumbufs_process_max_rss_bytes is not positive")
	}
	g := (nr - or) / or
	c := &RSSCheck{Old: or, New: nr, Growth: g, Pass: g <= limit, OldPeaks: op, NewPeaks: np}
	if !c.Pass {
		res.Pass = false
	}
	res.RSS = c
	return res, nil
}
