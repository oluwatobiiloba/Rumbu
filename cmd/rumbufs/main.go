// Command rumbufs is the RumbuFS file service.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage: rumbufs [command]

commands:
  serve        run the server (the default); serve --config <path> reads a YAML file
  probe        check a store's capability flags: probe [--config <path>] <store>
  policy       show the effective access policy for a key: policy explain [--config <path>] [--generated] [--] <store> <key>
  healthcheck  probe the local server's /health
  apikey new   print a new API key and its config hash
  version      print the version
`

// Exit codes (C14).
const (
	exitOK         = 0
	exitFailure    = 1
	exitUsage      = 2
	exitDifference = 3
)

func run(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	return dispatch(ctx, args, environ, stdout, stderr, serveHooks{})
}

func dispatch(ctx context.Context, args, environ []string, stdout, stderr io.Writer, hooks serveHooks) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	rest := []string{}
	if len(args) > 1 {
		rest = args[1:]
	}
	switch {
	case cmd == "serve":
		cfgPath, ok := parseServeArgs(rest)
		if !ok {
			_, _ = fmt.Fprint(stderr, usage)
			return exitUsage
		}
		return serve(ctx, environ, cfgPath, stdout, stderr, hooks)
	case cmd == "probe":
		return probe(ctx, rest, environ, stdout, stderr, hooks)
	case cmd == "policy":
		return policyCmd(rest, environ, stdout, stderr)
	case cmd == "healthcheck" && len(rest) == 0:
		return healthcheck(ctx, environ, stderr)
	case cmd == "apikey" && len(rest) == 1 && rest[0] == "new":
		return apikeyNew(stdout, stderr)
	case cmd == "version" && len(rest) == 0:
		_, _ = fmt.Fprintf(stdout, "rumbufs %s\n", version)
		return exitOK
	}
	_, _ = fmt.Fprint(stderr, usage)
	return exitUsage
}

// parseServeArgs accepts only [--config <path>] or [--config=<path>]. The
// path must not be empty.
func parseServeArgs(args []string) (string, bool) {
	switch {
	case len(args) == 0:
		return "", true
	case len(args) == 2 && args[0] == "--config" && args[1] != "":
		return args[1], true
	case len(args) == 1 && strings.HasPrefix(args[0], "--config=") && len(args[0]) > len("--config="):
		return strings.TrimPrefix(args[0], "--config="), true
	}
	return "", false
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Environ(), os.Stdout, os.Stderr))
}
