package config

import (
	"errors"
	"fmt"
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
