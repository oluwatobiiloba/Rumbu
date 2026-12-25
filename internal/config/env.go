package config

import (
	"fmt"
	"regexp"
	"strings"
)

var storeNameRE = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

const maxNameLen = 63

func validName(n string) bool { return len(n) <= maxNameLen && storeNameRE.MatchString(n) }

// EnvName maps a store name to its env form: uppercase, "-" becomes "_".
func EnvName(store string) string {
	return strings.ToUpper(strings.ReplaceAll(store, "-", "_"))
}

// NameFromEnv maps an env-form name back to a store name, or refuses it if
// the result is not a valid name.
func NameFromEnv(env string) (string, error) {
	n := strings.ReplaceAll(strings.ToLower(env), "_", "-")
	if !validName(n) || EnvName(n) != env {
		return "", fmt.Errorf("name %q is not a valid store name in env form (uppercase letters, digits and _, mapping to ^[a-z][a-z0-9]*(-[a-z0-9]+)*$, at most 63 characters)", env)
	}
	return n, nil
}

const envPrefix = "RUMBUFS_"

// resolved is one set variable matched to a field.
type resolved struct {
	field  *field
	name   string // entry name for stores and API keys, else ""
	base   string // the variable without _FILE, for conflict checks
	env    string // the variable as given
	value  string // the value, or the path when file is set
	isFile bool
}

// resolve matches a variable (with the RUMBUFS_ prefix) to a field.
func resolve(env string) (*field, string, bool, bool) {
	rest := strings.TrimPrefix(env, envPrefix)
	if f, name, ok := lookup(rest); ok {
		return f, name, false, true
	}
	if base, ok := strings.CutSuffix(rest, "_FILE"); ok {
		if f, name, ok := lookup(base); ok && f.file {
			return f, name, true, true
		}
	}
	return nil, "", false, false
}

func lookup(rest string) (*field, string, bool) {
	for _, sec := range []string{"STORES__", "API_KEYS__"} {
		if after, ok := strings.CutPrefix(rest, sec); ok {
			name, fld, ok := strings.Cut(after, "__")
			if !ok {
				return nil, "", false
			}
			f, ok := fieldTable[sec+"<NAME>__"+fld]
			return f, name, ok
		}
	}
	f, ok := fieldTable[rest]
	return f, "", ok
}
