package transfer

import (
	"net/http"
	"testing"
	"time"
)

func TestReadConditions(t *testing.T) {
	h := http.Header{}
	h.Set("If-Match", `"a", W/"b"`)
	h.Set("If-None-Match", "*")
	h.Set("If-Modified-Since", "Sun, 06 Nov 1994 08:49:37 GMT")
	h.Set("If-Unmodified-Since", "not a date")
	c := ReadConditions(h)
	if c.IfMatch != `"a", W/"b"` || c.IfNoneMatch != "*" {
		t.Fatalf("etag headers not verbatim: %+v", c)
	}
	if want := time.Date(1994, 11, 6, 8, 49, 37, 0, time.UTC); !c.IfModifiedSince.Equal(want) {
		t.Fatalf("IfModifiedSince = %v", c.IfModifiedSince)
	}
	if !c.IfUnmodifiedSince.IsZero() {
		t.Fatalf("invalid date should be zero, got %v", c.IfUnmodifiedSince)
	}
	if z := ReadConditions(http.Header{}); !z.IfModifiedSince.IsZero() || z.IfMatch != "" {
		t.Fatalf("empty headers: %+v", z)
	}
}

// TestConditionListsJoin: the lines of one list header count together, and a
// header with no tag in it is no condition. Both readers agree.
func TestConditionListsJoin(t *testing.T) {
	h := http.Header{"If-Match": {`"a"`, `"b"`}, "If-None-Match": {`"c"`, `"d"`}}
	if c := ReadConditions(h); c.IfMatch != `"a","b"` || c.IfNoneMatch != `"c","d"` {
		t.Errorf("conditions = %+v", c)
	}
	now := time.Now()
	if p := EvalPreconditions(h, `"b"`, now, now); p != PreconditionPass {
		t.Errorf("a match in the second line: %v", p)
	}
	for _, v := range [][]string{{""}, {" "}, {"", ""}, {" , ,\t"}} {
		h := http.Header{"If-Match": v, "If-None-Match": v}
		if c := ReadConditions(h); c.IfMatch != "" || c.IfNoneMatch != "" {
			t.Errorf("%q: conditions = %+v", v, c)
		}
		if p := EvalPreconditions(h, `"b"`, now, now); p != PreconditionPass {
			t.Errorf("%q: %v", v, p)
		}
	}
}
