package access

import (
	"fmt"
	"strings"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// maxPublicCacheTTL is the longest public_cache_ttl a rule may set (ADR 0010).
const maxPublicCacheTTL = time.Hour

// DefaultClass is the store-level default_classification (ADR 0001).
type DefaultClass uint8

// DefaultClass values. DefaultAuto is the zero value.
const (
	DefaultAuto DefaultClass = iota
	DefaultNone
	DefaultInternal
	DefaultPII
	DefaultSensitive
)

// ParseDefaultClass accepts exactly the lowercase names.
func ParseDefaultClass(s string) (DefaultClass, bool) {
	switch s {
	case "auto":
		return DefaultAuto, true
	case "none":
		return DefaultNone, true
	case "internal":
		return DefaultInternal, true
	case "pii":
		return DefaultPII, true
	case "sensitive":
		return DefaultSensitive, true
	}
	return DefaultAuto, false
}

// String returns the config name.
func (d DefaultClass) String() string {
	switch d {
	case DefaultAuto:
		return "auto"
	case DefaultNone:
		return "none"
	case DefaultInternal:
		return "internal"
	case DefaultPII:
		return "pii"
	case DefaultSensitive:
		return "sensitive"
	}
	return "sensitive"
}

// classFor returns the class an object without an explicit class has, given
// the visibility it would have. It fails closed for an unknown value.
func (d DefaultClass) classFor(v backend.Visibility) backend.Class {
	switch d {
	case DefaultAuto:
		if v == backend.Public {
			return backend.ClassNone
		}
		return backend.ClassPII
	case DefaultNone:
		return backend.ClassNone
	case DefaultInternal:
		return backend.ClassInternal
	case DefaultPII:
		return backend.ClassPII
	case DefaultSensitive:
		return backend.ClassSensitive
	}
	return backend.ClassSensitive
}

// Rule is one entry of a store's rules list. A zero or nil field is not set.
type Rule struct {
	Match           string
	Visibility      *backend.Visibility
	MaxVisibility   *backend.Visibility
	Class           backend.Class
	PresignDirect   *bool
	SignedURLMaxTTL time.Duration
	PublicCacheTTL  *time.Duration
	MaxBytes        int64
	AllowedTypes    []string
	PublicRedirect  *bool
}

// RuleError says which rule field is invalid. Rule counts from 1.
type RuleError struct {
	Rule       int
	Field, Msg string
}

// Error describes the problem without any key.
func (e *RuleError) Error() string {
	if e.Field == "" {
		return fmt.Sprintf("rule %d: %s", e.Rule, e.Msg)
	}
	return fmt.Sprintf("rule %d: %s: %s", e.Rule, e.Field, e.Msg)
}

// ConflictError is the startup refusal for two equally specific rules that set
// visibility differently and can match one key (ADR 0010 section 3).
type ConflictError struct {
	A, B            int
	Prefix, Example string
}

// Error names both rules, the shared prefix and an example key.
func (e *ConflictError) Error() string {
	return fmt.Sprintf("rules %d and %d set visibility differently, are equally specific (prefix %q) and both match %q",
		e.A, e.B, e.Prefix, e.Example)
}

type compiled struct {
	Rule
	pat Pattern
}

// Policy is a store's validated default class and rules. It is immutable.
type Policy struct {
	def   DefaultClass
	rules []compiled
}

// DefaultPolicy is the policy of a store with no rules and an auto default.
func DefaultPolicy() *Policy { return &Policy{} }

// Default returns the store's default classification.
func (p *Policy) Default() DefaultClass { return p.def }

// NewPolicy validates the rules. The strings are startup warnings.
func NewPolicy(def DefaultClass, rules []Rule) (*Policy, []string, error) {
	p := &Policy{def: def, rules: make([]compiled, len(rules))}
	for i, r := range rules {
		pat, err := ParsePattern(r.Match)
		if err != nil {
			return nil, nil, &RuleError{Rule: i + 1, Field: "match", Msg: err.Error()}
		}
		if err := validateRule(i+1, r); err != nil {
			return nil, nil, err
		}
		p.rules[i] = compiled{Rule: r, pat: pat}
	}
	for i := range p.rules {
		a := p.rules[i]
		if a.Visibility == nil {
			continue
		}
		for j := i + 1; j < len(p.rules); j++ {
			b := p.rules[j]
			if b.Visibility == nil || *a.Visibility == *b.Visibility ||
				a.pat.Specificity() != b.pat.Specificity() || a.pat.Exact() != b.pat.Exact() {
				continue
			}
			if ex, ok := Overlap(a.pat, b.pat); ok {
				return nil, nil, &ConflictError{A: i + 1, B: j + 1, Prefix: a.pat.Prefix(), Example: ex}
			}
		}
	}
	var warns []string
	for i := range p.rules {
		a := p.rules[i]
		if a.AllowedTypes == nil {
			continue
		}
		for j := i + 1; j < len(p.rules); j++ {
			b := p.rules[j]
			if b.AllowedTypes == nil || typesIntersect(a.AllowedTypes, b.AllowedTypes) {
				continue
			}
			if _, ok := Overlap(a.pat, b.pat); ok {
				warns = append(warns, fmt.Sprintf("rules %d and %d (%q, %q) overlap but allow no common content type",
					i+1, j+1, a.pat.String(), b.pat.String()))
			}
		}
	}
	return p, warns, nil
}

func validateRule(n int, r Rule) error {
	bad := func(field, msg string) error { return &RuleError{Rule: n, Field: field, Msg: msg} }
	if r.Visibility != nil && *r.Visibility > backend.Public {
		return bad("visibility", "unknown value")
	}
	if r.MaxVisibility != nil && *r.MaxVisibility > backend.Public {
		return bad("max_visibility", "unknown value")
	}
	if r.Class > backend.ClassSensitive {
		return bad("classification", "unknown value")
	}
	if r.SignedURLMaxTTL != 0 && r.SignedURLMaxTTL < time.Second {
		return bad("signed_url_max_ttl", "must be at least 1s")
	}
	if r.PublicCacheTTL != nil && (*r.PublicCacheTTL < 0 || *r.PublicCacheTTL > maxPublicCacheTTL) {
		return bad("public_cache_ttl", "must be between 0 and 1h")
	}
	if r.MaxBytes < 0 {
		return bad("max_bytes", "must not be negative")
	}
	if r.AllowedTypes != nil {
		if len(r.AllowedTypes) == 0 {
			return bad("allowed_types", "must not be empty")
		}
		for _, t := range r.AllowedTypes {
			if !ValidType(t) {
				return bad("allowed_types", "entries must be lowercase type/subtype or type/*, without parameters")
			}
		}
	}
	if r.Visibility == nil && r.MaxVisibility == nil && r.Class == backend.ClassUnset && r.PresignDirect == nil &&
		r.SignedURLMaxTTL == 0 && r.PublicCacheTTL == nil && r.MaxBytes == 0 && r.AllowedTypes == nil && r.PublicRedirect == nil {
		return bad("", "sets nothing")
	}
	return nil
}

func tokenChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$&-^_.+", c) >= 0
}

// ValidType reports whether s can stand in a list of allowed types: lowercase
// type/subtype or type/*, without parameters.
func ValidType(s string) bool {
	typ, sub, ok := strings.Cut(s, "/")
	if !ok || typ == "" || sub == "" || typ == "*" {
		return false
	}
	for i := range len(typ) {
		if !tokenChar(typ[i]) {
			return false
		}
	}
	if sub == "*" {
		return true
	}
	for i := range len(sub) {
		if !tokenChar(sub[i]) {
			return false
		}
	}
	return true
}

func typeCompatible(a, b string) bool {
	if a == b {
		return true
	}
	at, as, _ := strings.Cut(a, "/")
	bt, bs, _ := strings.Cut(b, "/")
	return at == bt && (as == "*" || bs == "*")
}

func typesIntersect(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if typeCompatible(x, y) {
				return true
			}
		}
	}
	return false
}

// Matched describes one rule that matches a key. Rule counts from 1.
type Matched struct {
	Rule        int
	Pattern     string
	Prefix      string
	Specificity int
}

// Setting is one combined setting. Rules lists the rules that set it: for a
// visibility, the winner first and then the others in ascending order; for
// everything else, every setter in ascending order.
type Setting[T any] struct {
	Value T
	Set   bool
	Rules []int
}

// TypeList is one matching rule's allowed_types.
type TypeList struct {
	Rule  int
	Types []string
}

// Eval is the combined result of every rule matching one key.
type Eval struct {
	Matched         []Matched
	Visibility      Setting[backend.Visibility]
	Class           Setting[backend.Class]
	MaxVisibility   Setting[backend.Visibility]
	PresignDirect   Setting[bool]
	SignedURLMaxTTL Setting[time.Duration]
	PublicCacheTTL  Setting[time.Duration]
	MaxBytes        Setting[int64]
	AllowedTypes    []TypeList
	PublicRedirect  Setting[bool]
}

// TypeAllowed reports whether every matching rule's list allows the content
// type, compared as the media type without parameters, lowercased. With no
// list at all everything is allowed.
func (e Eval) TypeAllowed(contentType string) bool {
	for _, l := range e.AllowedTypes {
		if !TypeIn(l.Types, contentType) {
			return false
		}
	}
	return true
}

// TypeIn reports whether one list of allowed types covers contentType, whose
// parameters are ignored. A type/* is covered only by the same type/*.
func TypeIn(types []string, contentType string) bool {
	ct, _, _ := strings.Cut(contentType, ";")
	ct = strings.ToLower(strings.TrimSpace(ct))
	typ, _, _ := strings.Cut(ct, "/")
	for _, t := range types {
		if t == ct || (strings.HasSuffix(t, "/*") && strings.TrimSuffix(t, "*") == typ+"/") {
			return true
		}
	}
	return false
}

// ceiling folds a value into s; stricter reports whether v beats s.Value.
func ceiling[T any](s *Setting[T], n int, v T, stricter func(v, cur T) bool) {
	if !s.Set || stricter(v, s.Value) {
		s.Value = v
	}
	s.Set = true
	s.Rules = append(s.Rules, n)
}

// Evaluate combines every rule matching the key (ADR 0010). It never looks at
// the order of the rules for a value; rule numbers are for display only.
func (p *Policy) Evaluate(k key.Key) Eval {
	var e Eval
	raw := k.Raw()
	var visRules []int
	best := -1
	for i, r := range p.rules {
		if !r.pat.Match(raw) {
			continue
		}
		n := i + 1
		e.Matched = append(e.Matched, Matched{Rule: n, Pattern: r.pat.String(), Prefix: r.pat.Prefix(), Specificity: r.pat.Specificity()})
		if r.Visibility != nil {
			visRules = append(visRules, i)
			if best < 0 || outranks(r.pat, p.rules[best].pat) {
				best = i
			}
		}
		if r.Class != backend.ClassUnset {
			if r.Class > e.Class.Value {
				e.Class.Value = r.Class
			}
			e.Class.Set = true
			e.Class.Rules = append(e.Class.Rules, n)
		}
		if r.MaxVisibility != nil {
			ceiling(&e.MaxVisibility, n, *r.MaxVisibility, func(v, cur backend.Visibility) bool { return v < cur })
		}
		if r.PresignDirect != nil {
			ceiling(&e.PresignDirect, n, *r.PresignDirect, func(v, cur bool) bool { return !v && cur })
		}
		if r.PublicRedirect != nil {
			ceiling(&e.PublicRedirect, n, *r.PublicRedirect, func(v, cur bool) bool { return !v && cur })
		}
		if r.SignedURLMaxTTL != 0 {
			ceiling(&e.SignedURLMaxTTL, n, r.SignedURLMaxTTL, func(v, cur time.Duration) bool { return v < cur })
		}
		if r.PublicCacheTTL != nil {
			ceiling(&e.PublicCacheTTL, n, *r.PublicCacheTTL, func(v, cur time.Duration) bool { return v < cur })
		}
		if r.MaxBytes != 0 {
			ceiling(&e.MaxBytes, n, r.MaxBytes, func(v, cur int64) bool { return v < cur })
		}
		if r.AllowedTypes != nil {
			e.AllowedTypes = append(e.AllowedTypes, TypeList{Rule: n, Types: r.AllowedTypes})
		}
	}
	if best >= 0 {
		e.Visibility = Setting[backend.Visibility]{Value: *p.rules[best].Visibility, Set: true, Rules: []int{best + 1}}
		for _, i := range visRules {
			if i != best {
				e.Visibility.Rules = append(e.Visibility.Rules, i+1)
			}
		}
	}
	return e
}

// outranks reports whether a beats b for the visibility default: a longer
// literal prefix, or an exact pattern over a wildcard one of the same length.
// Equal rank goes to the smaller pattern string, so the winner never depends on
// the order of the list; a tie with different values was refused at load.
func outranks(a, b Pattern) bool {
	if a.Specificity() != b.Specificity() {
		return a.Specificity() > b.Specificity()
	}
	if a.Exact() != b.Exact() {
		return a.Exact()
	}
	return a.String() < b.String()
}
