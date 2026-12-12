// Package config loads Rumbu's strict, environment-only configuration.
package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/auth"
)

// Config is the loaded configuration.
type Config struct {
	Dev        bool
	LogHMACKey Secret
	SigningKeys,
	CursorKeys Ring
	Server   Server
	Log      Log
	Audit    Audit
	Transfer Transfer
	Stores   map[string]Store
	// APIKeys is keyed by entry name.
	APIKeys map[string]auth.Entry
	// Generated names the secrets dev mode made up, as env var names.
	Generated []string
}

// Server holds listener settings.
type Server struct {
	Addr                        string
	AllowPlainHTTP              bool
	DrainDelay, ShutdownTimeout time.Duration
}

// Log holds logging settings.
type Log struct{ Level slog.Level }

// Audit holds audit-record settings.
type Audit struct {
	Replica string
	RawIP   bool
}

// Transfer holds upload settings.
type Transfer struct {
	BufferBudgetMiB, MaxConcurrentUploads int
	PartReadTimeout                       time.Duration
}

// Store is one S3 bucket.
type Store struct {
	Endpoint, Region, Bucket     string
	PathStyle                    bool
	AccessKeyID, SecretAccessKey Secret
}

type storePart struct {
	Store
	seen map[string]bool
}

type keyPart struct {
	entry auth.Entry
	seen  map[string]bool
}

type loader struct {
	cfg    *Config
	stores map[string]*storePart
	keys   map[string]*keyPart
}

func (l *loader) store(name, fld string) *Store {
	p := l.stores[name]
	if p == nil {
		p = &storePart{seen: map[string]bool{}}
		l.stores[name] = p
	}
	p.seen[fld] = true
	return &p.Store
}

func (l *loader) apiKey(name string) *keyPart {
	p := l.keys[name]
	if p == nil {
		p = &keyPart{seen: map[string]bool{}}
		l.keys[name] = p
	}
	return p
}

func envErr(env string, err error) error { return fmt.Errorf("%s: %w", env, err) }

// Load builds a Config from environ ("KEY=value" entries). Only RUMBU_
// variables are read. readFile serves the _FILE forms. hostname is the
// default audit replica. It returns the config, warnings and an error that
// names the variable at fault.
func Load(environ []string, readFile func(string) ([]byte, error), hostname string) (*Config, []string, error) {
	l := &loader{
		cfg: &Config{
			Server:   Server{Addr: ":8080", ShutdownTimeout: 20 * time.Second},
			Log:      Log{Level: slog.LevelInfo},
			Audit:    Audit{Replica: hostname},
			Transfer: Transfer{BufferBudgetMiB: 64, MaxConcurrentUploads: 16, PartReadTimeout: 60 * time.Second},
		},
		stores: map[string]*storePart{},
		keys:   map[string]*keyPart{},
	}

	vars := map[string]string{}
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, envPrefix) {
			vars[k] = v
		}
	}
	names := make([]string, 0, len(vars))
	for k := range vars {
		names = append(names, k)
	}
	sort.Strings(names)

	var items []resolved
	byBase := map[string]string{}
	for _, env := range names {
		f, name, isFile, ok := resolve(env)
		if !ok {
			return nil, nil, fmt.Errorf("%s: unknown variable", env)
		}
		if strings.Contains(f.tmpl, "<NAME>") {
			if _, err := NameFromEnv(name); err != nil {
				return nil, nil, envErr(env, err)
			}
		}
		base := strings.TrimSuffix(env, "_FILE")
		if !isFile {
			base = env
		}
		if prev, dup := byBase[base]; dup {
			return nil, nil, fmt.Errorf("%s and %s are both set; use one", prev, env)
		}
		byBase[base] = env
		items = append(items, resolved{f, name, base, env, vars[env], isFile})
	}

	for _, it := range items {
		v := it.value
		if it.isFile {
			b, err := readFile(v)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: cannot read file: %w", it.env, err)
			}
			v = strings.TrimSuffix(string(b), "\n")
		}
		name := ""
		if strings.Contains(it.field.tmpl, "<NAME>") {
			name, _ = NameFromEnv(it.name)
		}
		if err := it.field.set(l, name, v); err != nil {
			return nil, nil, envErr(it.env, err)
		}
	}

	cfg := l.cfg
	var warnings []string
	if cfg.Dev {
		warnings = append(warnings, "RUMBU_DEV is true: development mode is on; never use it in production")
	}
	if err := l.requireSecrets(); err != nil {
		return nil, nil, err
	}
	for _, g := range cfg.Generated {
		warnings = append(warnings, fmt.Sprintf("%s was not set; generated a random value for this process only", g))
	}
	if err := l.buildStores(); err != nil {
		return nil, nil, err
	}
	if err := l.buildAPIKeys(); err != nil {
		return nil, nil, err
	}
	if !cfg.Server.AllowPlainHTTP && !loopback(cfg.Server.Addr) {
		warnings = append(warnings, fmt.Sprintf(
			"listening in plain HTTP on %s, which is not a loopback address; terminate TLS in front of Rumbu or set RUMBU_SERVER__ALLOW_PLAIN_HTTP=true to acknowledge", cfg.Server.Addr))
	}
	return cfg, warnings, nil
}

func (l *loader) requireSecrets() error {
	c := l.cfg
	gen := func(name string) ([]byte, error) {
		if !c.Dev {
			return nil, fmt.Errorf("%s (or %s_FILE) is required outside dev mode", name, name)
		}
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("%s: generate: %w", name, err)
		}
		c.Generated = append(c.Generated, name)
		return b, nil
	}
	if c.LogHMACKey.b == nil {
		b, err := gen("RUMBU_LOG_HMAC_KEY")
		if err != nil {
			return err
		}
		c.LogHMACKey = Secret{b: b}
	}
	for _, r := range []struct {
		name string
		dst  *Ring
	}{{"RUMBU_SIGNING_KEYS", &c.SigningKeys}, {"RUMBU_CURSOR_KEY", &c.CursorKeys}} {
		if *r.dst != nil {
			continue
		}
		b, err := gen(r.name)
		if err != nil {
			return err
		}
		*r.dst = Ring{{ID: "dev", Key: Secret{b: b}}}
	}
	return nil
}

func (l *loader) buildStores() error {
	c := l.cfg
	switch len(l.stores) {
	case 0:
		return errors.New("RUMBU_STORES__<NAME>__BUCKET: exactly one store is required")
	case 1:
	default:
		return errors.New("RUMBU_STORES__<NAME>__*: more than one store is set; multiple stores arrive in alpha.2")
	}
	c.Stores = map[string]Store{}
	for name, p := range l.stores {
		prefix := "RUMBU_STORES__" + EnvName(name) + "__"
		for _, f := range []string{"BUCKET", "REGION", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY"} {
			if !p.seen[f] {
				return fmt.Errorf("%s%s is required", prefix, f)
			}
		}
		if strings.HasPrefix(p.Endpoint, "http://") && !c.Dev {
			return fmt.Errorf("%sENDPOINT: plain-HTTP endpoints are only allowed in dev mode (RUMBU_DEV=true)", prefix)
		}
		c.Stores[name] = p.Store
	}
	return nil
}

func (l *loader) buildAPIKeys() error {
	c := l.cfg
	c.APIKeys = map[string]auth.Entry{}
	names := make([]string, 0, len(l.keys))
	for n := range l.keys {
		names = append(names, n)
	}
	sort.Strings(names)
	ids := map[string]string{}
	for _, n := range names {
		p := l.keys[n]
		prefix := "RUMBU_API_KEYS__" + EnvName(n) + "__"
		for _, f := range []string{"HASH", "SCOPES", "PREFIXES"} {
			if !p.seen[f] {
				return fmt.Errorf("%s%s is required", prefix, f)
			}
		}
		if prev, dup := ids[p.entry.ID]; dup {
			return fmt.Errorf("%sHASH: same key id as %sHASH", prefix, prev)
		}
		ids[p.entry.ID] = prefix
		c.APIKeys[n] = p.entry
	}
	return nil
}

// loopback reports whether the listen address names a loopback host. An
// empty host (all interfaces) is not loopback.
func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
