//go:build bench

package main

import (
	"math"
	"strings"
	"testing"
)

// run builds one bench report with the given RumbuFS PUT and GET throughput against a direct
// throughput of 100 MiB/s on both ops and both sizes.
func run(put, get float64, rss float64) Run {
	mk := func(size string) sizeResult {
		return sizeResult{
			Size:    size,
			RumbuFS: pathResult{Put: stats{ThroughputMiBs: put}, Get: stats{ThroughputMiBs: get}},
			Direct:  pathResult{Put: stats{ThroughputMiBs: 100}, Get: stats{ThroughputMiBs: 100}},
		}
	}
	return Run{Results: []sizeResult{mk("1MiB"), mk("64MiB")}, PeakRSSBytes: &rss}
}

func three(put, get, rss float64) []Run {
	return []Run{run(put, get, rss), run(put, get, rss), run(put, get, rss)}
}

// containers builds three runs per container. The metric grows to the given peak (MB) in the last.
func containers(peaksMB ...float64) []Run {
	var out []Run
	for _, p := range peaksMB {
		out = append(out, run(80, 80, p*1e6*0.7), run(80, 80, p*1e6*0.9), run(80, 80, p*1e6))
	}
	return out
}

func near(a, b float64) bool { return math.Abs(a-b) < 1 }

func TestCompare(t *testing.T) {
	const limit = 0.15
	old := three(80, 80, 50e6)

	t.Run("14 percent drop passes", func(t *testing.T) {
		res, err := Compare(old, three(80*0.86, 80, 50e6), 3, limit)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Pass {
			t.Fatalf("14%% drop should pass: %+v", res)
		}
	})
	t.Run("16 percent drop fails", func(t *testing.T) {
		res, err := Compare(old, three(80*0.84, 80, 50e6), 3, limit)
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
	t.Run("an old image that moved nothing is an error", func(t *testing.T) {
		if res, err := Compare(three(80, 0, 50e6), old, 3, limit); err == nil {
			t.Fatalf("no error: %+v", res)
		}
	})
	t.Run("16 percent RSS growth fails", func(t *testing.T) {
		res, err := Compare(old, three(80, 80, 50e6*1.16), 3, limit)
		if err != nil {
			t.Fatal(err)
		}
		if res.Pass || res.RSS == nil || res.RSS.Pass {
			t.Fatalf("16%% RSS growth should fail: %+v", res)
		}
	})
	t.Run("14 percent RSS growth passes", func(t *testing.T) {
		res, err := Compare(old, three(80, 80, 50e6*1.14), 3, limit)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Pass {
			t.Fatalf("14%% RSS growth should pass: %+v", res)
		}
	})
	t.Run("RSS of one container is its peak, not the middle of its runs", func(t *testing.T) {
		// rumbufs_process_max_rss_bytes only grows within one container, so the runs
		// are not independent samples. Figures from a local gate run on 2026-12-12:
		// the medians differ by +19.9%, the peaks by +3.5%.
		od := []Run{run(80, 80, 63991808), run(80, 80, 64086016), run(80, 80, 79495168)}
		nw := []Run{run(80, 80, 67837952), run(80, 80, 76816384), run(80, 80, 82321408)}
		res, err := Compare(od, nw, 3, limit)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Pass || res.RSS == nil || res.RSS.Old != 79495168 || res.RSS.New != 82321408 {
			t.Fatalf("peak RSS 79.5 MB -> 82.3 MB should pass: %+v", res.RSS)
		}
	})
	t.Run("RSS is the mean over the containers", func(t *testing.T) {
		// Peaks in MB of five fresh containers each of alpha.2 and beta.1, measured
		// on 2026-12-24. The third alpha.2 container against the second beta.1 one
		// is +20.1%, so one container per image can fail by chance.
		od := containers(95.8, 87.1, 88.6, 101.2, 96.7)
		nw := containers(95.7, 106.4, 100.6, 91.0, 100.9)
		res, err := Compare(od, nw, 3, limit)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Pass || !near(res.RSS.Old, 93.88e6) || !near(res.RSS.New, 98.92e6) || len(res.RSS.OldPeaks) != 5 || len(res.RSS.NewPeaks) != 5 {
			t.Fatalf("mean 93.88 MB -> 98.92 MB should pass: %+v", res.RSS)
		}
		if res, err = Compare(od[6:9], nw[3:6], 3, limit); err != nil || res.Pass {
			t.Fatalf("one container each, 88.6 MB -> 106.4 MB, should fail: %+v %v", res.RSS, err)
		}
	})
	t.Run("a chance high median passes", func(t *testing.T) {
		// CI on the tag v0.1.0-rc.1, 2026-12-26: +16.1% by median, +12.7% by mean. The same
		// commit had -1.3% by median on main minutes before (R238).
		od := containers(90.558464, 94.326784, 85.762048, 90.157056, 86.511616)
		nw := containers(106.414080, 97.841152, 107.786240, 87.576576, 104.665088)
		res, err := Compare(od, nw, 3, limit)
		if err != nil || !res.Pass || res.RSS.Growth < 0.127 || res.RSS.Growth > 0.128 {
			t.Fatalf("want a pass at +12.7%%: %+v %v", res.RSS, err)
		}
	})
	t.Run("RSS growth in all containers fails, in one it passes", func(t *testing.T) {
		od := containers(90, 90, 90, 90, 90)
		if res, err := Compare(od, containers(97, 105, 112, 105, 105), 3, limit); err != nil || res.Pass || res.RSS.Pass {
			t.Fatalf("+16.4%% on average should fail: %+v %v", res.RSS, err)
		}
		if res, err := Compare(od, containers(90, 90, 90, 90, 125), 3, limit); err != nil || !res.Pass {
			t.Fatalf("one high container should pass: %+v %v", res.RSS, err)
		}
	})
	t.Run("a part of a container is an error", func(t *testing.T) {
		if _, err := Compare(old, old[:2], 3, limit); err == nil || !strings.Contains(err.Error(), "whole containers") {
			t.Fatalf("two of three runs = %v, want an error", err)
		}
		if _, err := Compare(old, old, 0, limit); err == nil {
			t.Fatal("want an error for 0 runs per container")
		}
	})
	t.Run("RSS growth in the last run alone fails", func(t *testing.T) {
		nw := []Run{run(80, 80, 50e6), run(80, 80, 50e6), run(80, 80, 50e6*1.16)}
		res, err := Compare(old, nw, 3, limit)
		if err != nil {
			t.Fatal(err)
		}
		if res.Pass || res.RSS == nil || res.RSS.Pass {
			t.Fatalf("a 16%% higher peak should fail: %+v", res.RSS)
		}
	})
	t.Run("median of 3 ignores one throughput outlier", func(t *testing.T) {
		nw := []Run{run(80, 80, 50e6), run(10, 80, 50e6), run(80, 80, 50e6)}
		res, err := Compare(old, nw, 3, limit)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Pass {
			t.Fatalf("one outlier run should be ignored: %+v", res)
		}
		// And the outlier on the old side is ignored the same way.
		od := []Run{run(80, 80, 50e6), run(400, 80, 50e6), run(80, 80, 50e6)}
		res, err = Compare(od, three(80, 80, 50e6), 3, limit)
		if err != nil || !res.Pass {
			t.Fatalf("old-side outlier should be ignored: %+v %v", res, err)
		}
	})
	t.Run("p99 is reported only", func(t *testing.T) {
		nw := three(80, 80, 50e6)
		for i := range nw {
			for j := range nw[i].Results {
				nw[i].Results[j].RumbuFS.Put.P99ms = 1e6
			}
		}
		res, err := Compare(old, nw, 3, limit)
		if err != nil || !res.Pass {
			t.Fatalf("p99 must not fail the compare: %+v %v", res, err)
		}
	})
	t.Run("a size missing on one side is an error", func(t *testing.T) {
		nw := three(80, 80, 50e6)
		for i := range nw {
			nw[i].Results = nw[i].Results[:1]
		}
		if _, err := Compare(old, nw, 3, limit); err == nil || !strings.Contains(err.Error(), "64MiB") {
			t.Fatalf("want an error naming 64MiB, got %v", err)
		}
		if _, err := Compare(nw, old, 3, limit); err == nil {
			t.Fatal("want an error when the old side lacks a size")
		}
	})
	t.Run("missing RSS on either side is an error", func(t *testing.T) {
		nw := three(80, 80, 50e6)
		nw[1].PeakRSSBytes = nil
		if _, err := Compare(old, nw, 3, limit); err == nil || !strings.Contains(err.Error(), "rumbufs_process_max_rss_bytes") {
			t.Fatalf("want an RSS error for the new side, got %v", err)
		}
		od := three(80, 80, 50e6)
		od[0].PeakRSSBytes = nil
		if _, err := Compare(od, three(80, 80, 50e6), 3, limit); err == nil || !strings.Contains(err.Error(), "rumbufs_process_max_rss_bytes") {
			t.Fatalf("want an RSS error for the old side, got %v", err)
		}
	})
	t.Run("empty input is an error", func(t *testing.T) {
		if _, err := Compare(nil, old, 3, limit); err == nil {
			t.Fatal("want an error for no old runs")
		}
	})
}
