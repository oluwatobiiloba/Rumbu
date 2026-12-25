package main

import (
	"crypto/rand"
	"fmt"
	"io"

	"github.com/oluwatobiiloba/rumbufs/internal/auth"
)

// apikeyNew prints a fresh API key and the hash to put in config.
func apikeyNew(stdout, stderr io.Writer) int {
	apiKey, stored, err := auth.Generate(rand.Reader)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "rumbufs: cannot generate an API key")
		return exitFailure
	}
	_, _ = fmt.Fprintf(stdout, "API_KEY=%s\nAPI_KEY_HASH=%s\n", apiKey, stored)
	return exitOK
}
