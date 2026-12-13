package transfer

import (
	"net/http"
	"testing"
	"time"
)

func TestEvalPreconditions(t *testing.T) {
	t.Parallel()
	const etag = `"abc"`
	now := time.Date(2026, 12, 13, 12, 0, 0, 500_000_000, time.UTC)
	mod := now.Add(-time.Minute)
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	d := func(t time.Time) string { return t.UTC().Format(http.TimeFormat) }

	tests := []struct {
		name string
		h    http.Header
		want Precondition
	}{
		{"none", http.Header{}, PreconditionPass},
		{"if-match star", http.Header{"If-Match": {"*"}}, PreconditionPass},
		{"if-match list", http.Header{"If-Match": {`"zz", ` + etag}}, PreconditionPass},
		{"if-match across lines", http.Header{"If-Match": {`"zz"`, etag}}, PreconditionPass},
		{"if-match weak is not strong", http.Header{"If-Match": {"W/" + etag}}, PreconditionFailed},
		{"if-match miss", http.Header{"If-Match": {`"zz"`}}, PreconditionFailed},
		{"if-match beats if-none-match", http.Header{"If-Match": {`"zz"`}, "If-None-Match": {etag}}, PreconditionFailed},
		{"if-match ok skips unmodified-since", http.Header{"If-Match": {etag}, "If-Unmodified-Since": {d(past)}}, PreconditionPass},
		{"unmodified-since fails", http.Header{"If-Unmodified-Since": {d(past)}}, PreconditionFailed},
		{"unmodified-since ok", http.Header{"If-Unmodified-Since": {d(future)}}, PreconditionPass},
		{"unmodified-since invalid ignored", http.Header{"If-Unmodified-Since": {"nope"}}, PreconditionPass},
		{"unmodified-since two lines ignored", http.Header{"If-Unmodified-Since": {d(past), d(past)}}, PreconditionPass},
		{"if-none-match hit", http.Header{"If-None-Match": {etag}}, PreconditionNotModified},
		{"if-none-match weak header", http.Header{"If-None-Match": {"W/" + etag}}, PreconditionNotModified},
		{"if-none-match star", http.Header{"If-None-Match": {"*"}}, PreconditionNotModified},
		{"if-none-match across lines", http.Header{"If-None-Match": {`"zz"`, etag}}, PreconditionNotModified},
		{"if-none-match miss", http.Header{"If-None-Match": {`"zz"`}}, PreconditionPass},
		{"if-none-match miss ignores modified-since", http.Header{"If-None-Match": {`"zz"`}, "If-Modified-Since": {d(now)}}, PreconditionPass},
		{"modified-since not modified", http.Header{"If-Modified-Since": {d(now)}}, PreconditionNotModified},
		{"modified-since equal to last-modified", http.Header{"If-Modified-Since": {d(mod)}}, PreconditionNotModified},
		{"modified-since modified", http.Header{"If-Modified-Since": {d(past)}}, PreconditionPass},
		{"modified-since in the future ignored", http.Header{"If-Modified-Since": {d(future)}}, PreconditionPass},
		{"modified-since invalid ignored", http.Header{"If-Modified-Since": {"nope"}}, PreconditionPass},
		{"modified-since two lines ignored", http.Header{"If-Modified-Since": {d(now), d(now)}}, PreconditionPass},
		{"unmodified-since before none-match", http.Header{"If-Unmodified-Since": {d(past)}, "If-None-Match": {etag}}, PreconditionFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := EvalPreconditions(tt.h, etag, mod, now); got != tt.want {
				t.Fatalf("got %d, want %d", got, tt.want)
			}
		})
	}

	t.Run("weak object tag matches strong header", func(t *testing.T) {
		t.Parallel()
		h := http.Header{"If-None-Match": {`W/"x"`}}
		if got := EvalPreconditions(h, `"x"`, mod, now); got != PreconditionNotModified {
			t.Fatalf("got %d", got)
		}
	})
}

func TestIfRangeMatches(t *testing.T) {
	t.Parallel()
	mod := time.Date(2026, 12, 13, 12, 0, 0, 900_000_000, time.UTC)
	date := mod.Truncate(time.Second).Format(http.TimeFormat)
	tests := []struct {
		v    string
		want bool
	}{
		{`"abc"`, true}, {`"zz"`, false}, {`W/"abc"`, false}, {date, true},
		{mod.Add(-time.Hour).Format(http.TimeFormat), false}, {"junk", false}, {"", false},
	}
	for _, tt := range tests {
		if got := IfRangeMatches(tt.v, `"abc"`, mod); got != tt.want {
			t.Errorf("IfRangeMatches(%q) = %v, want %v", tt.v, got, tt.want)
		}
	}
}

func TestResolveRange(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		hdr        string
		size       int64
		start, end int64
		ok         bool
	}{
		{"zero byte object", "bytes=0-", 0, 0, 0, false},
		{"zero byte suffix", "bytes=-5", 0, 0, 0, false},
		{"start at size", "bytes=10-", 10, 0, 0, false},
		{"start past size", "bytes=15-20", 10, 0, 0, false},
		{"suffix longer than size", "bytes=-50", 10, 0, 9, true},
		{"open from 5", "bytes=5-", 10, 5, 9, true},
		{"end clamps", "bytes=5-100", 10, 5, 9, true},
		{"exact", "bytes=2-4", 10, 2, 4, true},
		{"suffix", "bytes=-3", 10, 7, 9, true},
	}
	for _, tt := range tests {
		r, res := ParseRange(tt.hdr)
		if res != RangeOK {
			t.Fatalf("%s: parse result %d", tt.name, res)
		}
		s, e, ok := r.Resolve(tt.size)
		if ok != tt.ok || (ok && (s != tt.start || e != tt.end)) {
			t.Errorf("%s: got %d,%d,%v want %d,%d,%v", tt.name, s, e, ok, tt.start, tt.end, tt.ok)
		}
	}
	if _, res := ParseRange("bytes=-0"); res != RangeUnsatisfiable {
		t.Errorf("bytes=-0 should be unsatisfiable, got %d", res)
	}
	if _, _, ok := (ByteRange{Suffix: 0, Start: 0, End: -1}).Resolve(10); !ok {
		t.Error("open range on 10 bytes should be ok")
	}
}
