package config

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/ratelimit"
	"github.com/oluwatobiiloba/rumbufs/internal/token"
)

func TestTokenSettings(t *testing.T) {
	c, _ := mustLoad(t, devEnv()...)
	if c.Tokens.Caps != token.DefaultCaps() || c.Tokens.IntakeDefaultTTL != 15*time.Minute {
		t.Fatalf("defaults = %+v", c.Tokens)
	}
	c, _ = mustLoad(t, with(devEnv(),
		"RUMBUFS_TOKENS__TTL_CAP__NONE=12h", "RUMBUFS_TOKENS__TTL_CAP__INTERNAL=24h", "RUMBUFS_TOKENS__TTL_CAP__PII=10m",
		"RUMBUFS_TOKENS__TTL_CAP__SENSITIVE=1s", "RUMBUFS_TOKENS__INTAKE_DEFAULT_TTL=5m")...)
	want := Tokens{
		Caps:             token.Caps{None: 12 * time.Hour, Internal: 24 * time.Hour, PII: 10 * time.Minute, Sensitive: time.Second},
		IntakeDefaultTTL: 5 * time.Minute,
		RateLimit:        ratelimit.Config{PerSecond: 50, Burst: 100, Clients: 10000},
		UploadRateLimit:  ratelimit.Config{PerSecond: 5, Burst: 20, Clients: 10000},
	}
	if !reflect.DeepEqual(c.Tokens, want) {
		t.Fatalf("tokens = %+v, want %+v", c.Tokens, want)
	}
	for _, kv := range [][2]string{
		{"RUMBUFS_TOKENS__TTL_CAP__NONE", "24h1s"},
		{"RUMBUFS_TOKENS__TTL_CAP__INTERNAL", "25h"},
		{"RUMBUFS_TOKENS__TTL_CAP__PII", "16m"},
		{"RUMBUFS_TOKENS__TTL_CAP__SENSITIVE", "6m"},
		{"RUMBUFS_TOKENS__TTL_CAP__SENSITIVE", "0s"},
		{"RUMBUFS_TOKENS__TTL_CAP__SENSITIVE", "999ms"},
		{"RUMBUFS_TOKENS__TTL_CAP__PII", "-1m"},
		{"RUMBUFS_TOKENS__TTL_CAP__PII", "15"},
		{"RUMBUFS_TOKENS__INTAKE_DEFAULT_TTL", "16m"},
		{"RUMBUFS_TOKENS__INTAKE_DEFAULT_TTL", ""},
		{"RUMBUFS_TOKENS__TTL_CAP__SECRET", "1m"},
	} {
		wantErr(t, kv[0], with(devEnv(), kv[0]+"="+kv[1])...)
	}
}

func TestTokenRouteSettings(t *testing.T) {
	c, _ := mustLoad(t, devEnv()...)
	if c.Tokens.RateLimit != (ratelimit.Config{PerSecond: 50, Burst: 100, Clients: 10000}) || c.Tokens.CORSOrigins != nil {
		t.Fatalf("defaults = %+v", c.Tokens)
	}
	c, _ = mustLoad(t, with(devEnv(),
		"RUMBUFS_TOKENS__RATE_LIMIT__PER_SECOND=0.5", "RUMBUFS_TOKENS__RATE_LIMIT__BURST=3", "RUMBUFS_TOKENS__RATE_LIMIT__CLIENTS=4",
		"RUMBUFS_TOKENS__CORS_ORIGINS=https://app.example.com, http://localhost:3000,https://[2001:db8::1]:8443")...)
	want := []string{"https://app.example.com", "http://localhost:3000", "https://[2001:db8::1]:8443"}
	if c.Tokens.RateLimit != (ratelimit.Config{PerSecond: 0.5, Burst: 3, Clients: 4}) || !slices.Equal(c.Tokens.CORSOrigins, want) {
		t.Fatalf("env = %+v", c.Tokens)
	}
	c, _ = mustLoad(t, with(devEnv(), "RUMBUFS_TOKENS__CORS_ORIGINS=*")...)
	if !slices.Equal(c.Tokens.CORSOrigins, []string{"*"}) {
		t.Fatalf("star = %q", c.Tokens.CORSOrigins)
	}
	c = mustYAML(t, twoStores+"tokens:\n  cors_origins: [\"https://a.example.com\", \"https://b.example.com\"]\n  rate_limit:\n    per_second: 5\n    burst: 6\n    clients: 7\n")
	if !slices.Equal(c.Tokens.CORSOrigins, []string{"https://a.example.com", "https://b.example.com"}) ||
		c.Tokens.RateLimit != (ratelimit.Config{PerSecond: 5, Burst: 6, Clients: 7}) {
		t.Fatalf("yaml = %+v", c.Tokens)
	}
	c = mustYAML(t, twoStores+"tokens:\n  cors_origins: \"*\"\n")
	if !slices.Equal(c.Tokens.CORSOrigins, []string{"*"}) {
		t.Fatalf("yaml star = %q", c.Tokens.CORSOrigins)
	}
	c, _ = mustLoad(t, with(devEnv(), "RUMBUFS_TOKENS__UPLOAD_RATE_LIMIT__PER_SECOND=0.5",
		"RUMBUFS_TOKENS__UPLOAD_RATE_LIMIT__BURST=3", "RUMBUFS_TOKENS__UPLOAD_RATE_LIMIT__TOKENS=4")...)
	if c.Tokens.UploadRateLimit != (ratelimit.Config{PerSecond: 0.5, Burst: 3, Clients: 4}) ||
		c.Tokens.RateLimit != (ratelimit.Config{PerSecond: 50, Burst: 100, Clients: 10000}) {
		t.Fatalf("upload limit = %+v", c.Tokens)
	}
	c = mustYAML(t, twoStores+"tokens:\n  upload_rate_limit:\n    per_second: 8\n    burst: 9\n    tokens: 10\n")
	if c.Tokens.UploadRateLimit != (ratelimit.Config{PerSecond: 8, Burst: 9, Clients: 10}) {
		t.Fatalf("yaml upload limit = %+v", c.Tokens)
	}
	for _, kv := range [][2]string{
		{"RUMBUFS_TOKENS__UPLOAD_RATE_LIMIT__PER_SECOND", "0"},
		{"RUMBUFS_TOKENS__UPLOAD_RATE_LIMIT__BURST", "0"},
		{"RUMBUFS_TOKENS__UPLOAD_RATE_LIMIT__TOKENS", "0"},
		{"RUMBUFS_TOKENS__UPLOAD_RATE_LIMIT__CLIENTS", "5"},
		{"RUMBUFS_TOKENS__RATE_LIMIT__PER_SECOND", "0"},
		{"RUMBUFS_TOKENS__RATE_LIMIT__PER_SECOND", "NaN"},
		{"RUMBUFS_TOKENS__RATE_LIMIT__BURST", "0"},
		{"RUMBUFS_TOKENS__RATE_LIMIT__CLIENTS", "0"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", ""},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "null"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "app.example.com"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "https://app.example.com/"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "https://app.example.com/x"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "https://*.example.com"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "https://App.example.com"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "HTTPS://app.example.com"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "https://app.example.com:443"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "http://app.example.com:80"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "https://app.example.com:"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "https://user@app.example.com"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "https://app.example.com?x"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "https://b\u00fccher.example"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "ftp://app.example.com"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "https://a.example.com,*"},
		{"RUMBUFS_TOKENS__CORS_ORIGINS", "https://a.example.com,"},
	} {
		wantErr(t, kv[0], with(devEnv(), kv[0]+"="+kv[1])...)
	}
}
