// Command rumbu is the Rumbu file service.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage: rumbu [command]

commands:
  serve        run the server (the default)
  healthcheck  probe the local server's /health
  apikey new   print a new API key and its config hash
  version      print the version
`

// Exit codes (C14).
const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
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
	case cmd == "serve" && len(rest) == 0:
		return serve(ctx, environ, stdout, stderr, hooks)
	case cmd == "healthcheck" && len(rest) == 0:
		return healthcheck(ctx, environ, stderr)
	case cmd == "apikey" && len(rest) == 1 && rest[0] == "new":
		return apikeyNew(stdout, stderr)
	case cmd == "version" && len(rest) == 0:
		_, _ = fmt.Fprintf(stdout, "rumbu %s\n", version)
		return exitOK
	}
	_, _ = fmt.Fprint(stderr, usage)
	return exitUsage
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Environ(), os.Stdout, os.Stderr))
}
