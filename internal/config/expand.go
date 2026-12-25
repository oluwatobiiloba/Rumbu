package config

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// expand replaces ${NAME} in a YAML scalar with the value of the process
// environment variable NAME. "$${" stands for a literal "${". The result is
// not scanned again, so a value that contains ${...} stays as it is. Only the
// plain ${NAME} form exists: there are no defaults and no nesting. Errors name
// the variable, never a value.
func expand(s string, env func(string) (string, bool)) (string, error) {
	if !strings.Contains(s, "$") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '$' {
			b.WriteByte(s[i])
			i++
			continue
		}
		switch {
		case i+1 < len(s) && s[i+1] == '$':
			if i+2 < len(s) && s[i+2] == '{' {
				b.WriteByte('$') // $${ is a literal ${
			} else {
				b.WriteString("$$")
			}
			i += 2
		case i+1 < len(s) && s[i+1] == '{':
			end := strings.IndexByte(s[i:], '}')
			if end < 0 {
				return "", errors.New("unclosed ${ (write $${ for a literal ${)")
			}
			name := s[i+2 : i+end]
			if !validVarName(name) {
				return "", errors.New("only ${NAME} is supported, with NAME made of letters, digits and _ (no defaults; write $${ for a literal ${)")
			}
			v, ok := env(name)
			if !ok {
				return "", fmt.Errorf("%s is not set", name)
			}
			b.WriteString(v)
			i += end + 1
		default:
			b.WriteByte('$')
			i++
		}
	}
	return b.String(), nil
}

func validVarName(n string) bool {
	if n == "" || (n[0] >= '0' && n[0] <= '9') {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// quoted matches a string as %q prints it.
var quoted = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// gotValue matches the value of a setting, as every error and warning names it.
var gotValue = regexp.MustCompile(`got ` + quoted.String())

// maxShown is the longest value a message repeats, enough to see a typing
// error. The shortest secret RumbuFS takes for itself has 44 characters, an S3
// secret about 40.
const maxShown = 16

// hideExpanded is safeText for an error.
func hideExpanded(err error, used map[string]string) error {
	if err == nil {
		return nil
	}
	if msg := safeText(err.Error(), used); msg != err.Error() {
		return errors.New(msg)
	}
	return err
}

// safeText returns an error or a warning with every value that came from a
// ${NAME} reference shown as the reference, and a value of more than maxShown
// bytes as its length. The setting may be the wrong place for a secret, and the
// text goes to the log. A message that repeats a setting must write got %q.
func safeText(msg string, used map[string]string) string {
	return gotValue.ReplaceAllStringFunc(hideValues(msg, used), func(s string) string {
		v, uerr := strconv.Unquote(strings.TrimPrefix(s, "got "))
		if uerr != nil {
			return "got another value"
		}
		own := v // without the references
		for n := range used {
			own = strings.ReplaceAll(own, "${"+n+"}", "")
		}
		if len(own) <= maxShown {
			return s
		}
		return fmt.Sprintf("got a value of %d bytes", len(v))
	})
}

// hideValues puts the references back. Messages quote every value they show, so
// only the quoted parts are searched.
func hideValues(msg string, used map[string]string) string {
	names := slices.Collect(maps.Keys(used))
	// The longest value first: a short one may be part of it.
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(used[b]), len(used[a])), strings.Compare(a, b))
	})
	return quoted.ReplaceAllStringFunc(msg, func(q string) string {
		v, err := strconv.Unquote(q)
		if err != nil {
			return q
		}
		shown := v
		for _, n := range names {
			shown = strings.ReplaceAll(shown, used[n], "${"+n+"}")
		}
		if shown == v {
			return q
		}
		return strconv.Quote(shown)
	})
}
