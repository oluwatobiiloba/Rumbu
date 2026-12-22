package config

import (
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/token"
)

func TestTokenSettings(t *testing.T) {
	c, _ := mustLoad(t, devEnv()...)
	if c.Tokens.Caps != token.DefaultCaps() || c.Tokens.IntakeDefaultTTL != 15*time.Minute {
		t.Fatalf("defaults = %+v", c.Tokens)
	}
	c, _ = mustLoad(t, with(devEnv(),
		"RUMBU_TOKENS__TTL_CAP__NONE=12h", "RUMBU_TOKENS__TTL_CAP__INTERNAL=24h", "RUMBU_TOKENS__TTL_CAP__PII=10m",
		"RUMBU_TOKENS__TTL_CAP__SENSITIVE=1s", "RUMBU_TOKENS__INTAKE_DEFAULT_TTL=5m")...)
	want := Tokens{
		Caps:             token.Caps{None: 12 * time.Hour, Internal: 24 * time.Hour, PII: 10 * time.Minute, Sensitive: time.Second},
		IntakeDefaultTTL: 5 * time.Minute,
	}
	if c.Tokens != want {
		t.Fatalf("tokens = %+v, want %+v", c.Tokens, want)
	}
	for _, kv := range [][2]string{
		{"RUMBU_TOKENS__TTL_CAP__NONE", "24h1s"},
		{"RUMBU_TOKENS__TTL_CAP__INTERNAL", "25h"},
		{"RUMBU_TOKENS__TTL_CAP__PII", "16m"},
		{"RUMBU_TOKENS__TTL_CAP__SENSITIVE", "6m"},
		{"RUMBU_TOKENS__TTL_CAP__SENSITIVE", "0s"},
		{"RUMBU_TOKENS__TTL_CAP__SENSITIVE", "999ms"},
		{"RUMBU_TOKENS__TTL_CAP__PII", "-1m"},
		{"RUMBU_TOKENS__TTL_CAP__PII", "15"},
		{"RUMBU_TOKENS__INTAKE_DEFAULT_TTL", "16m"},
		{"RUMBU_TOKENS__INTAKE_DEFAULT_TTL", ""},
		{"RUMBU_TOKENS__TTL_CAP__SECRET", "1m"},
	} {
		wantErr(t, kv[0], with(devEnv(), kv[0]+"="+kv[1])...)
	}
}
