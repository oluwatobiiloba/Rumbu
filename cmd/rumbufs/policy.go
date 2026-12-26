package main

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/oluwatobiiloba/rumbu/internal/key"
)

const policyUsage = "usage: rumbufs policy explain [--config <path>] [--generated] [--] <store> <key>\n"

// parsePolicyExplainArgs accepts --config <path> or --config=<path>,
// --generated, and exactly two names (store, key), in any order. After "--"
// everything is a name, so a key may start with "-". help is true for -h or
// --help.
func parsePolicyExplainArgs(args []string) (cfgPath, store, rawKey string, generated, help, ok bool) {
	var names []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, names = args[:i], args[i+1:]
	}
	var before []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			return "", "", "", false, true, true
		case a == "--generated":
			generated = true
		case a == "--config":
			if i+1 >= len(args) || args[i+1] == "" || cfgPath != "" {
				return "", "", "", false, false, false
			}
			i++
			cfgPath = args[i]
		case strings.HasPrefix(a, "--config="):
			if len(a) == len("--config=") || cfgPath != "" {
				return "", "", "", false, false, false
			}
			cfgPath = strings.TrimPrefix(a, "--config=")
		case strings.HasPrefix(a, "-") && a != "-":
			return "", "", "", false, false, false
		default:
			before = append(before, a)
		}
	}
	names = append(before, names...)
	if len(names) != 2 {
		return "", "", "", false, false, false
	}
	return cfgPath, names[0], names[1], generated, false, true
}

// policyCmd runs `rumbufs policy`. Only `explain` exists.
func policyCmd(args, environ []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "explain" {
		_, _ = fmt.Fprint(stderr, policyUsage)
		return exitUsage
	}
	cfgPath, store, rawKey, generated, help, ok := parsePolicyExplainArgs(args[1:])
	if help {
		_, _ = fmt.Fprint(stdout, policyUsage)
		return exitOK
	}
	if !ok {
		_, _ = fmt.Fprint(stderr, policyUsage)
		return exitUsage
	}
	// The messages never carry the key: it may be a secret path.
	k, err := key.Parse(rawKey)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "rumbufs: invalid key")
		return exitUsage
	}
	if k.IsReserved() {
		_, _ = fmt.Fprintln(stderr, "rumbufs: reserved key")
		return exitUsage
	}
	cfg, err := loadConfig(cfgPath, environ)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rumbufs: %v\n", err)
		return exitFailure
	}
	sc, found := cfg.Stores[store]
	if !found {
		_, _ = fmt.Fprintln(stderr, "rumbufs: unknown store")
		return exitUsage
	}
	if !sc.Caps.KeepsApart(k) {
		_, _ = fmt.Fprintln(stderr, "rumbufs: this store has no such key: it would read it as another name")
		return exitUsage
	}
	_, _ = fmt.Fprint(stdout, sc.Policy.Explain(k, generated))
	return exitOK
}
