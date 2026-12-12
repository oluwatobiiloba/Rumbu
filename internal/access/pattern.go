package access

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Pattern is a parsed rule pattern (ADR 0010 section 1): a list of segments
// split on "/", each a literal, "*" (exactly one segment) or "**".
type Pattern struct {
	src string
	// segs is the matching form: a trailing "**" (one or more segments) is
	// rewritten as "*", "**" so every "**" in it means zero or more.
	segs   []string
	prefix string
	exact  bool
}

// ParsePattern parses and validates a rule pattern. It refuses an empty
// pattern, a leading "/", "." and ".." segments, adjacent "**", wildcards that
// are not a whole segment, and literals that are not valid NFC UTF-8. An empty
// literal segment is allowed because keys may contain "//".
func ParsePattern(s string) (Pattern, error) {
	if s == "" {
		return Pattern{}, errors.New("empty pattern")
	}
	if s[0] == '/' {
		return Pattern{}, errors.New("pattern starts with /")
	}
	parts := strings.Split(s, "/")
	firstWild := -1
	for i, seg := range parts {
		switch {
		case seg == "*" || seg == "**":
			if seg == "**" && i > 0 && parts[i-1] == "**" {
				return Pattern{}, errors.New("adjacent ** segments")
			}
			if firstWild < 0 {
				firstWild = i
			}
		case strings.Contains(seg, "*"):
			return Pattern{}, fmt.Errorf("wildcard must be a whole segment: %q", seg)
		case seg == "." || seg == "..":
			return Pattern{}, fmt.Errorf("segment %q is not allowed", seg)
		case !utf8.ValidString(seg):
			return Pattern{}, errors.New("pattern is not valid UTF-8")
		case !norm.NFC.IsNormalString(seg):
			return Pattern{}, errors.New("pattern is not NFC")
		}
	}
	p := Pattern{src: s, exact: firstWild < 0}
	if p.exact {
		p.prefix = s
	} else {
		for _, seg := range parts[:firstWild] {
			p.prefix += seg + "/"
		}
	}
	p.segs = parts
	if last := len(parts) - 1; parts[last] == "**" {
		p.segs = append(append([]string{}, parts[:last]...), "*", "**")
	}
	return p, nil
}

// Match reports whether the raw key text matches the pattern.
func (p Pattern) Match(raw string) bool {
	n := len(p.segs)
	cur := make([]bool, n+1)
	next := make([]bool, n+1)
	cur[0] = true
	closure := func(s []bool) {
		for i := 0; i < n; i++ {
			if s[i] && p.segs[i] == "**" {
				s[i+1] = true
			}
		}
	}
	closure(cur)
	rest := raw
	for {
		seg, after, more := strings.Cut(rest, "/")
		clear(next)
		for i := 0; i < n; i++ {
			if !cur[i] {
				continue
			}
			switch p.segs[i] {
			case "**":
				next[i] = true
			case "*":
				next[i+1] = true
			default:
				if p.segs[i] == seg {
					next[i+1] = true
				}
			}
		}
		closure(next)
		cur, next = next, cur
		if !more {
			return cur[n]
		}
		rest = after
	}
}

// Specificity is the length in bytes of the literal prefix before the first
// wildcard segment (the whole pattern when it has none).
func (p Pattern) Specificity() int { return len(p.prefix) }

// Exact reports whether the pattern has no wildcard.
func (p Pattern) Exact() bool { return p.exact }

// Prefix returns the literal prefix before the first wildcard segment.
func (p Pattern) Prefix() string { return p.prefix }

// String returns the pattern as written.
func (p Pattern) String() string { return p.src }

// Overlap reports whether some key matches both patterns and, if so, returns
// one such key. Wildcard-only positions become "x" and "**" takes as few
// segments as it can.
func Overlap(a, b Pattern) (example string, ok bool) {
	type state struct{ i, j int }
	type result struct {
		segs []string
		ok   bool
	}
	memo := map[state]result{}
	var solve func(i, j int) ([]string, bool)
	solve = func(i, j int) ([]string, bool) {
		if i == len(a.segs) && j == len(b.segs) {
			return nil, true
		}
		st := state{i, j}
		if r, seen := memo[st]; seen {
			return r.segs, r.ok
		}
		segs, ok := func() ([]string, bool) {
			aw := i < len(a.segs) && a.segs[i] == "**"
			bw := j < len(b.segs) && b.segs[j] == "**"
			if aw {
				if s, ok := solve(i+1, j); ok {
					return s, true
				}
			}
			if bw {
				if s, ok := solve(i, j+1); ok {
					return s, true
				}
			}
			if i >= len(a.segs) || j >= len(b.segs) || (aw && bw) {
				return nil, false
			}
			as, bs := a.segs[i], b.segs[j]
			var seg string
			switch {
			case as != "*" && as != "**" && bs != "*" && bs != "**":
				if as != bs {
					return nil, false
				}
				seg = as
			case as != "*" && as != "**":
				seg = as
			case bs != "*" && bs != "**":
				seg = bs
			default:
				seg = "x"
			}
			ni, nj := i, j
			if !aw {
				ni++
			}
			if !bw {
				nj++
			}
			s, ok := solve(ni, nj)
			if !ok {
				return nil, false
			}
			return append([]string{seg}, s...), true
		}()
		memo[st] = result{segs, ok}
		return segs, ok
	}
	segs, ok := solve(0, 0)
	if !ok {
		return "", false
	}
	return strings.Join(segs, "/"), true
}
