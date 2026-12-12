//go:build bench

package main

import (
	"strings"
	"testing"
)

// run builds one bench report with the given Rumbu PUT and GET throughput against a direct
// throughput of 100 MiB/s on both ops and both sizes.
func run(put, get float64, rss float64) Run {
	mk := func(size string) sizeResult {
		return sizeResult{
			Size:   size,
			Rumbu:  pathResult{Put: stats{ThroughputMiBs: put}, Get: stats{ThroughputMiBs: get}},
			Direct: pathResult{Put: stats{ThroughputMiBs: 100}, Get: stats{ThroughputMiBs: 100}},
		}
	}
	return Run{Results: []sizeResult{mk("1MiB"), mk("64MiB")}, PeakRSSBytes: &rss}
}

func three(put, get, rss float64) []Run {
	return []Run{run(put, get, rss), run(put, get, rss), run(put, get, rss)}
}

func TestCompare(t *testing.T) {
	const limit = 0.15
	old := three(80, 80, 50e6)

	t.Run("14 percent drop passes", func(t *testing.T) {
		res, err := Compare(old, three(80*0.86, 80, 50e6), limit)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Pass {
			t.Fatalf("14%% drop should pass: %+v", res)
		}
	})
	t.Run("16 percent drop fails", func(t *testing.T) {
		res, err := Compare(old, three(80*0.84, 80, 50e6), limit)
		if err != nil {
			t.Fatal(err)
		}
		if res.Pass {
			t.Fatalf("16%% drop should fail: %+v", res)
		}
		var found bool
		for _, c := range res.Shares {
			if c.Size == "1MiB" && c.Op == "put" && !c.Pass {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected a failing 1MiB put share: %+v", res.Shares)
		}
	})
	t.Run("16 percent RSS growth fails", func(t *testing.T) {
		res, err := Compare(old, three(80, 80, 50e6*1.16), limit)
		if err != nil {
			t.Fatal(err)
		}
		if res.Pass || res.RSS == nil || res.RSS.Pass {
			t.Fatalf("16%% RSS growth should fail: %+v", res)
		}
	})
	t.Run("14 percent RSS growth passes", func(t *testing.T) {
		res, err := Compare(old, three(80, 80, 50e6*1.14), limit)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Pass {
			t.Fatalf("14%% RSS growth should pass: %+v", res)
		}
	})
	t.Run("RSS compares the peak over the runs, not the median", func(t *testing.T) {
		// rumbu_process_max_rss_bytes only grows within one container, so the runs
		// are not independent samples. Figures from a local gate run on 2026-12-12:
		// the medians differ by +19.9%, the peaks by +3.5%.
		od := []Run{run(80, 80, 63991808), run(80, 80, 64086016), run(80, 80, 79495168)}
		nw := []Run{run(80, 80, 67837952), run(80, 80, 76816384), run(80, 80, 82321408)}
		res, err := Compare(od, nw, limit)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Pass || res.RSS == nil || res.RSS.Old != 79495168 || res.RSS.New != 82321408 {
			t.Fatalf("peak RSS 79.5 MB -> 82.3 MB should pass: %+v", res.RSS)
		}
	})
	t.Run("RSS growth in the last run alone fails", func(t *testing.T) {
		nw := []Run{run(80, 80, 50e6), run(80, 80, 50e6), run(80, 80, 50e6*1.16)}
		res, err := Compare(old, nw, limit)
		if err != nil {
			t.Fatal(err)
		}
		if res.Pass || res.RSS == nil || res.RSS.Pass {
			t.Fatalf("a 16%% higher peak should fail: %+v", res.RSS)
		}
	})
	t.Run("median of 3 ignores one throughput outlier", func(t *testing.T) {
		nw := []Run{run(80, 80, 50e6), run(10, 80, 50e6), run(80, 80, 50e6)}
		res, err := Compare(old, nw, limit)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Pass {
			t.Fatalf("one outlier run should be ignored: %+v", res)
		}
		// And the outlier on the old side is ignored the same way.
		od := []Run{run(80, 80, 50e6), run(400, 80, 50e6), run(80, 80, 50e6)}
		res, err = Compare(od, three(80, 80, 50e6), limit)
		if err != nil || !res.Pass {
			t.Fatalf("old-side outlier should be ignored: %+v %v", res, err)
		}
	})
	t.Run("p99 is reported only", func(t *testing.T) {
		nw := three(80, 80, 50e6)
		for i := range nw {
			for j := range nw[i].Results {
				nw[i].Results[j].Rumbu.Put.P99ms = 1e6
			}
		}
		res, err := Compare(old, nw, limit)
		if err != nil || !res.Pass {
			t.Fatalf("p99 must not fail the compare: %+v %v", res, err)
		}
	})
	t.Run("a size missing on one side is an error", func(t *testing.T) {
		nw := three(80, 80, 50e6)
		for i := range nw {
			nw[i].Results = nw[i].Results[:1]
		}
		if _, err := Compare(old, nw, limit); err == nil || !strings.Contains(err.Error(), "64MiB") {
			t.Fatalf("want an error naming 64MiB, got %v", err)
		}
		if _, err := Compare(nw, old, limit); err == nil {
			t.Fatal("want an error when the old side lacks a size")
		}
	})
	t.Run("missing RSS on either side is an error", func(t *testing.T) {
		nw := three(80, 80, 50e6)
		nw[1].PeakRSSBytes = nil
		if _, err := Compare(old, nw, limit); err == nil || !strings.Contains(err.Error(), "rumbu_process_max_rss_bytes") {
			t.Fatalf("want an RSS error for the new side, got %v", err)
		}
		od := three(80, 80, 50e6)
		od[0].PeakRSSBytes = nil
		if _, err := Compare(od, three(80, 80, 50e6), limit); err == nil || !strings.Contains(err.Error(), "rumbu_process_max_rss_bytes") {
			t.Fatalf("want an RSS error for the old side, got %v", err)
		}
	})
	t.Run("empty input is an error", func(t *testing.T) {
		if _, err := Compare(nil, old, limit); err == nil {
			t.Fatal("want an error for no old runs")
		}
	})
}
