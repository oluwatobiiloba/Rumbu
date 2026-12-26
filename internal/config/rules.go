package config

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
)

const rulesTmpl = "STORES__<NAME>__RULES"

// maxRuleCacheTTL mirrors the ceiling access enforces, so the message can
// say "at most 1h" before NewPolicy is called.
const maxRuleCacheTTL = time.Hour

// yamlRule is one rule read from the config file with its YAML lines.
type yamlRule struct {
	rule  access.Rule
	line  int
	lines map[string]int // line of each field's value
}

var ruleFields = []string{
	"match", "visibility", "classification", "max_visibility", "presign_direct",
	"signed_url_max_ttl", "public_cache_ttl", "max_bytes", "allowed_types", "public_redirect",
}

// rules walks stores.<name>.rules, a sequence of mappings. Rule numbers and
// element numbers count from 1.
func (w *walker) rules(n *yaml.Node, path []string, name string) error {
	here := strings.Join(path, ".")
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		return yamlErr(here, n.Line, "must be a sequence of rules")
	}
	var out []yamlRule
	for i, rn := range n.Content {
		rp := fmt.Sprintf("%s[%d]", here, i+1)
		if rn.Kind != yaml.MappingNode {
			return yamlErr(rp, rn.Line, "must be a mapping")
		}
		yr, err := w.rule(rn, rp)
		if err != nil {
			return err
		}
		out = append(out, yr)
	}
	if w.rulesOf == nil {
		w.rulesOf = map[string][]yamlRule{}
	}
	w.rulesOf[name] = out
	return nil
}

func (w *walker) rule(n *yaml.Node, rp string) (yamlRule, error) {
	yr := yamlRule{line: n.Line, lines: map[string]int{}}
	ps, err := pairs(n, []string{rp})
	if err != nil {
		return yr, err
	}
	r := &yr.rule
	var hasMatch bool
	for _, p := range ps {
		k := p.key.Value
		fp := rp + "." + k
		yr.lines[k] = p.val.Line
		known := false
		for _, f := range ruleFields {
			known = known || f == k
		}
		if !known {
			return yr, yamlErr(fp, p.key.Line, "unknown field; the fields are %s", strings.Join(ruleFields, ", "))
		}
		if k == "allowed_types" {
			if r.AllowedTypes, err = w.stringSeq(fp, p.val); err != nil {
				return yr, err
			}
			continue
		}
		v, err := w.scalarValue(fp, p.val)
		if err != nil {
			return yr, err
		}
		if err := setRuleField(r, k, v); err != nil {
			return yr, yamlErr(fp, p.val.Line, "%v", err)
		}
		hasMatch = hasMatch || k == "match"
	}
	if !hasMatch {
		return yr, yamlErr(rp+".match", n.Line, "match is required")
	}
	return yr, nil
}

func (w *walker) stringSeq(path string, n *yaml.Node) ([]string, error) {
	if n.Kind != yaml.SequenceNode {
		return nil, yamlErr(path, n.Line, "must be a sequence of strings")
	}
	out := make([]string, 0, len(n.Content))
	for i, c := range n.Content {
		v, err := w.scalarValue(fmt.Sprintf("%s[%d]", path, i+1), c)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func setRuleField(r *access.Rule, k, v string) error {
	switch k {
	case "match":
		r.Match = v
	case "visibility", "max_visibility":
		vis, ok := backend.LookupVisibility(v)
		if !ok {
			return fmt.Errorf("must be private or public, got %q", v)
		}
		if k == "visibility" {
			r.Visibility = &vis
		} else {
			r.MaxVisibility = &vis
		}
	case "classification":
		c, ok := backend.LookupClass(v)
		if !ok {
			return fmt.Errorf("must be one of none, internal, pii, sensitive, got %q", v)
		}
		r.Class = c
	case "presign_direct":
		var b bool
		if err := setBool(&b, v); err != nil {
			return err
		}
		r.PresignDirect = &b
	case "public_redirect":
		var b bool
		if err := setBool(&b, v); err != nil {
			return err
		}
		r.PublicRedirect = &b
	case "signed_url_max_ttl":
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Second {
			return fmt.Errorf("must be a duration of at least 1s, such as 5m, got %q", v)
		}
		r.SignedURLMaxTTL = d
	case "public_cache_ttl":
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return fmt.Errorf("must be a duration of at least 0, such as 10m, got %q", v)
		}
		if d > maxRuleCacheTTL {
			return fmt.Errorf("must be at most 1h, got %q", v)
		}
		r.PublicCacheTTL = &d
	case "max_bytes":
		n, err := parseMaxBytes(v)
		if err != nil {
			return err
		}
		r.MaxBytes = n
	}
	return nil
}

// parseMaxBytes reads a plain integer, or an integer followed by KiB, MiB,
// GiB or TiB (case-sensitive, no space). The result is above 0.
func parseMaxBytes(v string) (int64, error) {
	bad := fmt.Errorf("must be an integer above 0, optionally followed by KiB, MiB, GiB or TiB, got %q", v)
	digits, unit := v, ""
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB"} {
		if d, ok := strings.CutSuffix(v, u); ok {
			digits, unit = d, u
		}
	}
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return 0, bad
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 0, fmt.Errorf("is too large, got %q", v)
		}
		return 0, bad
	}
	if n <= 0 {
		return 0, bad
	}
	shift := map[string]uint{"": 0, "KiB": 10, "MiB": 20, "GiB": 30, "TiB": 40}[unit]
	if n > math.MaxInt64>>shift {
		return 0, fmt.Errorf("is too large, got %q", v)
	}
	return n << shift, nil
}

// checkRedirects refuses a rule that redirects on a store that cannot sign
// links: the visitor would never be redirected, and nothing would say so.
func checkRedirects(name string, caps backend.Capabilities, yrs []yamlRule) error {
	for i, yr := range yrs {
		if on := yr.rule.PublicRedirect; on != nil && *on && !caps.Presign {
			return yamlErr(fmt.Sprintf("stores.%s.rules[%d].public_redirect", name, i+1), yr.lines["public_redirect"],
				"needs the store capability presign, which is false")
		}
	}
	return nil
}

// buildPolicy makes a store's policy and maps access's errors to YAML paths.
func buildPolicy(name string, def access.DefaultClass, yrs []yamlRule) (*access.Policy, []string, error) {
	if len(yrs) == 0 && def == access.DefaultAuto {
		return access.DefaultPolicy(), nil, nil
	}
	rules := make([]access.Rule, len(yrs))
	for i, yr := range yrs {
		rules[i] = yr.rule
	}
	p, warns, err := access.NewPolicy(def, rules)
	if err != nil {
		var re *access.RuleError
		var ce *access.ConflictError
		switch {
		case errors.As(err, &re):
			path := fmt.Sprintf("stores.%s.rules[%d]", name, re.Rule)
			line := 0
			if re.Rule >= 1 && re.Rule <= len(yrs) {
				yr := yrs[re.Rule-1]
				line = yr.line
				if l, ok := yr.lines[re.Field]; ok && re.Field != "" {
					line = l
				}
			}
			if re.Field == "" {
				return nil, nil, yamlErr(path, line, "%s", re.Msg)
			}
			return nil, nil, yamlErr(path+"."+re.Field, line, "%s", re.Msg)
		case errors.As(err, &ce):
			return nil, nil, fmt.Errorf("stores.%s.rules: %s", name, ce.Error())
		}
		return nil, nil, fmt.Errorf("stores.%s.rules: %w", name, err)
	}
	for i, w := range warns {
		warns[i] = "stores." + name + ": " + w
	}
	return p, warns, nil
}
