package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
)

func TestDispatchConfigFlagMissingValue(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"serve", "--config"}, nil, &out, &errOut); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}

func TestRunDispatch(t *testing.T) {
	ctx := context.Background()
	t.Run("version", func(t *testing.T) {
		var out, errOut bytes.Buffer
		if code := run(ctx, []string{"version"}, nil, &out, &errOut); code != 0 {
			t.Fatalf("exit %d", code)
		}
		if got, want := out.String(), "rumbufs dev\n"; got != want {
			t.Fatalf("got %q want %q", got, want)
		}
	})
	for _, args := range [][]string{{"bogus"}, {"apikey"}, {"apikey", "old"}, {"version", "x"}, {"healthcheck", "x"}} {
		var out, errOut bytes.Buffer
		if code := run(ctx, args, nil, &out, &errOut); code != 2 {
			t.Fatalf("%v: exit %d, want 2", args, code)
		}
		if !strings.Contains(errOut.String(), "usage: rumbufs") || out.Len() != 0 {
			t.Fatalf("%v: stderr %q stdout %q", args, errOut.String(), out.String())
		}
	}
	t.Run("config flag missing value", func(t *testing.T) {
		for _, args := range [][]string{{"serve", "--config"}, {"serve", "--config", ""}, {"serve", "--config="}, {"serve", "--bogus"}, {"serve", "--config", "a", "b"}} {
			var out, errOut bytes.Buffer
			if code := run(ctx, args, nil, &out, &errOut); code != 2 {
				t.Fatalf("%q: exit %d, want 2", args, code)
			}
			if !strings.Contains(errOut.String(), "--config") || !strings.Contains(errOut.String(), "probe") {
				t.Fatalf("usage lacks --config or probe: %q", errOut.String())
			}
		}
	})
	t.Run("apikey new", func(t *testing.T) {
		var out, errOut bytes.Buffer
		if code := run(ctx, []string{"apikey", "new"}, nil, &out, &errOut); code != 0 {
			t.Fatalf("exit %d: %s", code, errOut.String())
		}
		lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("lines = %q", lines)
		}
		keyRe := regexp.MustCompile(`^API_KEY=(rmb_([a-z2-7]{12})_([a-z2-7]{52}))$`)
		hashRe := regexp.MustCompile(`^API_KEY_HASH=([a-z2-7]{12}):sha256:([0-9a-f]{64})$`)
		km, hm := keyRe.FindStringSubmatch(lines[0]), hashRe.FindStringSubmatch(lines[1])
		if km == nil || hm == nil {
			t.Fatalf("lines do not match: %d %d", len(lines[0]), len(lines[1]))
		}
		sum := sha256.Sum256([]byte(km[3]))
		if km[2] != hm[1] || hex.EncodeToString(sum[:]) != hm[2] {
			t.Fatal("hash does not agree with key")
		}
	})
}
