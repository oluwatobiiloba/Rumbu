package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

// maxConfigBytes bounds the config file.
const maxConfigBytes = 1 << 20

// yamlItem is one setting read from the config file.
type yamlItem struct {
	f      *field
	name   string // store or API key name, else ""
	isFile bool   // the <field>_file form: val is a path
	path   string // e.g. stores.docs.bucket
	line   int
	val    string
	vals   []string
}

func yamlErr(path string, line int, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if path == "" {
		return fmt.Errorf("config file (line %d): %s", line, msg)
	}
	return fmt.Errorf("%s (line %d): %s", path, line, msg)
}

// parseYAML reads the config file into items. The file must hold one
// document of plain mappings, sequences and scalars: no anchors, aliases or
// merge keys, no duplicate keys, and only keys the field table knows. Scalars
// are expanded with env after parsing.
func parseYAML(data []byte, env func(string) (string, bool)) ([]yamlItem, map[string][]yamlRule, error) {
	if len(data) > maxConfigBytes {
		return nil, nil, errors.New("config file is larger than 1 MiB")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil, nil // an empty file sets nothing
		}
		return nil, nil, fmt.Errorf("config file is not valid YAML: %w", err)
	}
	var second yaml.Node
	if err := dec.Decode(&second); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("config file must hold one YAML document (found a second after ---)")
	}
	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	if err := rejectAnchors(root); err != nil {
		return nil, nil, err
	}
	if root.Kind != yaml.MappingNode {
		return nil, nil, yamlErr("", root.Line, "the top level must be a mapping")
	}
	w := &walker{env: env}
	if err := w.mapping(root, nil, "", ""); err != nil {
		return nil, nil, err
	}
	return w.items, w.rulesOf, nil
}

func rejectAnchors(n *yaml.Node) error {
	if n.Anchor != "" || n.Kind == yaml.AliasNode || (n.Kind == yaml.ScalarNode && n.Tag == "!!merge") {
		return yamlErr("", n.Line, "anchors and aliases are not allowed (this includes << merge keys)")
	}
	for _, c := range n.Content {
		if err := rejectAnchors(c); err != nil {
			return err
		}
	}
	return nil
}

type walker struct {
	env     func(string) (string, bool)
	items   []yamlItem
	rulesOf map[string][]yamlRule
}

type pair struct{ key, val *yaml.Node }

// pairs returns a mapping's entries, refusing non-scalar and duplicate keys.
// Keys are never expanded.
func pairs(n *yaml.Node, path []string) ([]pair, error) {
	var out []pair
	first := map[string]int{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		here := strings.Join(append(path[:len(path):len(path)], k.Value), ".")
		if k.Kind != yaml.ScalarNode {
			return nil, yamlErr(strings.Join(path, "."), k.Line, "keys must be plain names")
		}
		if line, dup := first[k.Value]; dup {
			return nil, yamlErr(here, k.Line, "duplicate key (first at line %d)", line)
		}
		first[k.Value] = k.Line
		out = append(out, pair{k, v})
	}
	return out, nil
}

func hasGroup(prefix string) bool {
	for _, f := range fieldList {
		if strings.HasPrefix(f.tmpl, prefix) {
			return true
		}
	}
	return false
}

func (w *walker) expand(path string, n *yaml.Node, s string) (string, error) {
	v, err := expand(s, w.env)
	if err != nil {
		return "", yamlErr(path, n.Line, "%v", err)
	}
	return v, nil
}

// scalarValue returns a scalar node's expanded text.
func (w *walker) scalarValue(path string, n *yaml.Node) (string, error) {
	if n.Kind != yaml.ScalarNode {
		return "", yamlErr(path, n.Line, "must be a scalar")
	}
	if n.Tag == "!!null" {
		return "", nil
	}
	return w.expand(path, n, n.Value)
}

// mapping walks a mapping whose keys map to fields under prefix (a template
// prefix such as "SERVER__" or "STORES__<NAME>__"). name is the entry name
// for stores and API keys.
func (w *walker) mapping(n *yaml.Node, path []string, prefix, name string) error {
	ps, err := pairs(n, path)
	if err != nil {
		return err
	}
	bases := map[string]string{}
	for _, p := range ps {
		k := p.key.Value
		kpath := append(path[:len(path):len(path)], k)
		here := strings.Join(kpath, ".")
		unknown := func() error {
			msg := "unknown key"
			if strings.HasSuffix(prefix, "__CAPABILITIES__") {
				msg += "; the capability flags are " + strings.Join(backend.FlagNames(), ", ")
			}
			return yamlErr(here, p.key.Line, "%s", msg)
		}
		if k != strings.ToLower(k) || k == "" {
			return unknown()
		}
		tmpl := prefix + strings.ToUpper(k)
		base, isFile := strings.CutSuffix(tmpl, "_FILE")
		f := fieldTable[tmpl]
		switch {
		case tmpl == rulesTmpl:
			if err := w.rules(p.val, kpath, name); err != nil {
				return err
			}
			continue
		case f != nil:
			isFile = false
		case isFile && fieldTable[base] != nil && fieldTable[base].file:
			f = fieldTable[base]
		case hasGroup(tmpl + "__<NAME>__"):
			if p.val.Kind != yaml.MappingNode {
				return yamlErr(here, p.val.Line, "must be a mapping of names")
			}
			if err := w.names(p.val, kpath, tmpl+"__<NAME>__"); err != nil {
				return err
			}
			continue
		case hasGroup(tmpl + "__"):
			if p.val.Kind != yaml.MappingNode {
				return yamlErr(here, p.val.Line, "must be a mapping")
			}
			if err := w.mapping(p.val, kpath, tmpl+"__", name); err != nil {
				return err
			}
			continue
		default:
			return unknown()
		}
		// Both forms of a secret in one mapping.
		fb := k
		if isFile {
			fb = strings.TrimSuffix(k, "_file")
		}
		if prev, dup := bases[fb]; dup {
			return yamlErr(here, p.key.Line, "%s and %s are both set; use one", prev, k)
		}
		bases[fb] = k
		it := yamlItem{f: f, name: name, isFile: isFile, path: here, line: p.val.Line}
		switch {
		case f.list && !isFile:
			it.vals, err = w.listValue(here, p.val, f.star)
		default:
			it.val, err = w.scalarValue(here, p.val)
		}
		if err != nil {
			return err
		}
		w.items = append(w.items, it)
	}
	return nil
}

func (w *walker) listValue(path string, n *yaml.Node, star bool) ([]string, error) {
	if n.Kind == yaml.ScalarNode && star {
		v, err := w.scalarValue(path, n)
		if err != nil {
			return nil, err
		}
		if v == "*" {
			return []string{"*"}, nil
		}
	}
	if n.Kind != yaml.SequenceNode {
		if star {
			return nil, yamlErr(path, n.Line, `must be a YAML sequence of strings, or the scalar "*"`)
		}
		return nil, yamlErr(path, n.Line, "must be a YAML sequence of strings, not a comma-separated string")
	}
	vals := make([]string, 0, len(n.Content))
	for i, c := range n.Content {
		v, err := w.scalarValue(fmt.Sprintf("%s[%d]", path, i), c)
		if err != nil {
			return nil, err
		}
		vals = append(vals, v)
	}
	return vals, nil
}

// names walks a mapping of entry names (stores, API keys) to field mappings.
func (w *walker) names(n *yaml.Node, path []string, prefix string) error {
	ps, err := pairs(n, path)
	if err != nil {
		return err
	}
	for _, p := range ps {
		kpath := append(path[:len(path):len(path)], p.key.Value)
		here := strings.Join(kpath, ".")
		if !validName(p.key.Value) {
			return yamlErr(here, p.key.Line, "not a valid name (lowercase letters, digits and -, starting with a letter, at most 63 characters)")
		}
		if p.val.Kind != yaml.MappingNode {
			return yamlErr(here, p.val.Line, "must be a mapping")
		}
		if err := w.mapping(p.val, kpath, prefix, p.key.Value); err != nil {
			return err
		}
	}
	return nil
}
