package main

import (
	"fmt"
	"io"

	"github.com/oluwatobiiloba/rumbu/internal/key"
)

const policyUsage = "usage: rumbufs policy explain [--config <path>] [--generated] [--] <store> <key>\n"

// parsePolicyExplainArgs accepts --config, --generated and exactly two names:
// store and key.
func parsePolicyExplainArgs(args []string) (cfgPath, store, rawKey string, generated, help, ok bool) {
	cfgPath, on, names, help, ok := splitArgs(args, "--generated")
	if help || !ok || len(names) != 2 {
		return "", "", "", false, help, help
	}
	return cfgPath, names[0], names[1], on["--generated"], false, true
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
	_, _ = fmt.Fprint(stdout, sc.Policy.Explain(k, generated))
	return exitOK
}
