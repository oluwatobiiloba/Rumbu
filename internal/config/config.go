// Package config loads RumbuFS's strict configuration from an optional YAML
// file and the environment.
package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/ratelimit"
	"github.com/oluwatobiiloba/rumbu/internal/token"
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
	Public   Public
	Tokens   Tokens
	Sweeper  Sweeper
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
	Timeouts                    Timeouts
	// TrustedProxies are the peers whose ClientIPHeader is believed. Each
	// prefix is masked.
	TrustedProxies []netip.Prefix
	// ClientIPHeader names the header read from a trusted peer.
	ClientIPHeader string
}

// Public holds the public route's settings.
type Public struct {
	RateLimit ratelimit.Config
	// NegativeTTL is how long a missing or private answer is remembered; 0
	// disables the negative cache.
	NegativeTTL     time.Duration
	NegativeEntries int
}

// Tokens holds the signed-token settings (ADR 0012 section 5).
type Tokens struct {
	// Caps are the longest lifetimes per class, at most the built-in ones.
	Caps token.Caps
	// IntakeDefaultTTL is the lifetime of an intake token whose request names
	// none.
	IntakeDefaultTTL time.Duration
	// RateLimit is per client address, on /v1/d and /v1/u together.
	RateLimit ratelimit.Config
	// UploadRateLimit is per upload token; Clients is how many tokens are kept.
	UploadRateLimit ratelimit.Config
	// CORSOrigins are the origins whose pages may call the token routes, or
	// "*" alone. Empty means no cross-origin access.
	CORSOrigins []string
}

// Sweeper says when open multipart uploads are aborted.
type Sweeper struct {
	// MaxAge is above the longest token life, so no upload in use is hit.
	MaxAge time.Duration
	// Interval is the pause between two sweeps.
	Interval time.Duration
}

// Timeouts are the per-route deadlines. WriteIdle is the GET write-idle
// deadline: how long one write to the client may take (R78, C7).
type Timeouts struct{ List, Object, Copy, BatchDelete, WriteIdle time.Duration }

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
	Endpoint, Region, Bucket string
	// PresignEndpoint is the address in presigned URLs. Empty means Endpoint.
	PresignEndpoint              string
	PathStyle                    bool
	AccessKeyID, SecretAccessKey Secret
	// Preset names the provider; Caps is the preset's capabilities with any
	// overrides applied.
	Preset string
	Caps   backend.Capabilities
	// Checksums is when_required or when_supported.
	Checksums      string
	MaxConnections int
	// SweepMultipart lets the sweeper abort old multipart uploads in the
	// bucket, whoever started them.
	SweepMultipart bool
	// ReusableUploadURLs allows presigned PUTs on a store without
	// conditional_put, where one URL works more than once.
	ReusableUploadURLs bool
	// Policy is the store's access policy; it is never nil after Load.
	Policy *access.Policy
}

type storePart struct {
	Store
	def   access.DefaultClass
	rules []yamlRule
	seen  map[string]bool
	flags map[string]bool // capability overrides
}

type keyPart struct {
	entry auth.Entry
	seen  map[string]bool
}

type loader struct {
	cfg    *Config
	stores map[string]*storePart
	keys   map[string]*keyPart
	// yamlNames records the entries the config file mentions ("STORES/docs"),
	// so errors about them use YAML paths.
	yamlNames map[string]bool
}

// ref names a field of a store or API key the way the operator wrote it: as
// a YAML path if the config file has the entry, else as the env variable.
func (l *loader) ref(section, name, fld string) string {
	if l.yamlNames[section+"/"+name] {
		return strings.ToLower(section) + "." + name + "." + strings.ToLower(strings.ReplaceAll(fld, "__", "."))
	}
	return "RUMBUFS_" + section + "__" + EnvName(name) + "__" + fld
}

func (l *loader) store(name, fld string) *Store {
	p := l.stores[name]
	if p == nil {
		p = &storePart{seen: map[string]bool{}, flags: map[string]bool{}}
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

// Sources is where Load reads configuration from.
type Sources struct {
	// Environ holds "KEY=value" entries. RUMBUFS_ variables are settings; any
	// variable can be named in a ${VAR} reference in the config file.
	Environ []string
	// ReadFile serves the config file and the _FILE forms.
	ReadFile func(string) ([]byte, error)
	// Hostname is the default audit replica.
	Hostname string
	// ConfigFile is the --config path; it wins over RUMBUFS_CONFIG.
	ConfigFile string
}

// Load builds a Config from an optional YAML file, then the environment: a
// variable replaces the same setting from the file. It returns the config,
// warnings and an error that names the variable or YAML path at fault.
func Load(s Sources) (_ *Config, warned []string, loadErr error) {
	l := &loader{
		cfg: &Config{
			Server: Server{
				Addr: ":8080", ShutdownTimeout: 20 * time.Second, ClientIPHeader: "X-Forwarded-For",
				Timeouts: Timeouts{List: 30 * time.Second, Object: 30 * time.Second, Copy: 5 * time.Minute, BatchDelete: 2 * time.Minute, WriteIdle: 60 * time.Second},
			},
			Log:      Log{Level: slog.LevelInfo},
			Audit:    Audit{Replica: s.Hostname},
			Transfer: Transfer{BufferBudgetMiB: 64, MaxConcurrentUploads: 16, PartReadTimeout: 60 * time.Second},
			Public: Public{
				RateLimit:   ratelimit.Config{PerSecond: 50, Burst: 100, Clients: 10000},
				NegativeTTL: 5 * time.Second, NegativeEntries: 10000,
			},
			Tokens: Tokens{
				Caps: token.DefaultCaps(), IntakeDefaultTTL: token.DefaultTTL,
				RateLimit:       ratelimit.Config{PerSecond: 50, Burst: 100, Clients: 10000},
				UploadRateLimit: ratelimit.Config{PerSecond: 5, Burst: 20, Clients: 10000},
			},
			Sweeper: Sweeper{MaxAge: 48 * time.Hour, Interval: time.Hour},
		},
		stores:    map[string]*storePart{},
		keys:      map[string]*keyPart{},
		yamlNames: map[string]bool{},
	}

	all := map[string]string{}
	vars := map[string]string{}
	for _, kv := range s.Environ {
		k, v, _ := strings.Cut(kv, "=")
		all[k] = v
		if strings.HasPrefix(k, envPrefix) {
			vars[k] = v
		}
	}
	// RUMBUFS_CONFIG names the file; it is not a setting.
	cfgPath, cfgName := s.ConfigFile, "the config file "+strconv.Quote(s.ConfigFile)
	if v, ok := vars["RUMBUFS_CONFIG"]; ok {
		if v == "" {
			return nil, nil, errors.New("RUMBUFS_CONFIG: must not be empty")
		}
		if cfgPath == "" {
			cfgPath, cfgName = v, "the file that RUMBUFS_CONFIG names"
		}
		delete(vars, "RUMBUFS_CONFIG")
	}
	names := make([]string, 0, len(vars))
	for k := range vars {
		names = append(names, k)
	}
	sort.Strings(names)

	used := map[string]string{} // the ${NAME} references of the file
	defer func() {
		loadErr = hideExpanded(loadErr, used)
		for i, w := range warned {
			warned[i] = safeText(w, used)
		}
	}()
	var yitems []yamlItem
	var yrules map[string][]yamlRule
	if cfgPath != "" {
		data, err := s.ReadFile(cfgPath)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot read %s: %w", cfgName, withoutPath(err))
		}
		yitems, yrules, err = parseYAML(data, func(n string) (string, bool) {
			v, ok := all[n]
			if ok && v != "" {
				used[n] = v
			}
			return v, ok
		})
		if err != nil {
			return nil, nil, err
		}
	}

	var items []resolved
	byBase := map[string]string{}
	for _, env := range names {
		f, name, isFile, ok := resolve(env)
		if !ok {
			if rest, ok := strings.CutPrefix(env, envPrefix+"STORES__"); ok && strings.HasSuffix(rest, "__RULES") && len(rest) > len("__RULES") {
				return nil, nil, fmt.Errorf("%s: rules can only be set in the config file", env)
			}
			if strings.Contains(env, "__CAPABILITIES__") {
				return nil, nil, fmt.Errorf("%s: unknown capability flag; the flags are %s", env, strings.ToUpper(strings.Join(backend.FlagNames(), ", ")))
			}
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

	readSecret := func(path string) (string, error) {
		b, err := s.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("cannot read the file: %w, got %q", withoutPath(err), path)
		}
		return strings.TrimSuffix(string(b), "\n"), nil
	}

	for _, it := range yitems {
		if it.name != "" {
			l.yamlNames[sectionOf(it.f.tmpl)+"/"+it.name] = true
		}
		var err error
		switch {
		case it.f.list && !it.isFile:
			err = it.f.setList(l, it.name, it.vals)
		case it.isFile:
			var v string
			if v, err = readSecret(it.val); err == nil {
				err = it.f.set(l, it.name, v)
			}
		default:
			err = it.f.set(l, it.name, it.val)
		}
		if err != nil {
			return nil, nil, yamlErr(it.path, it.line, "%v", err)
		}
	}

	for name, rs := range yrules {
		l.yamlNames["STORES/"+name] = true
		l.store(name, "RULES")
		l.stores[name].rules = rs
	}

	for _, it := range items {
		v := it.value
		if it.isFile {
			var err error
			if v, err = readSecret(v); err != nil {
				return nil, nil, envErr(it.env, err)
			}
		}
		name := ""
		if strings.Contains(it.field.tmpl, "<NAME>") {
			name, _ = NameFromEnv(it.name)
		}
		if err := it.field.applyEnv(l, name, v); err != nil {
			return nil, nil, envErr(it.env, err)
		}
	}

	cfg := l.cfg
	var warnings []string
	if cfg.Dev {
		warnings = append(warnings, "RUMBUFS_DEV is true: development mode is on; never use it in production")
	}
	if err := l.requireSecrets(); err != nil {
		return nil, nil, err
	}
	for _, g := range cfg.Generated {
		warnings = append(warnings, fmt.Sprintf("%s was not set; generated a random value for this process only", g))
	}
	sw, err := l.buildStores()
	if err != nil {
		return nil, nil, err
	}
	warnings = append(warnings, sw...)
	kw, err := l.buildAPIKeys()
	if err != nil {
		return nil, nil, err
	}
	warnings = append(warnings, kw...)
	if !cfg.Server.AllowPlainHTTP && !loopback(cfg.Server.Addr) {
		warnings = append(warnings, fmt.Sprintf(
			"listening in plain HTTP on %s, which is not a loopback address; terminate TLS in front of RumbuFS or set RUMBUFS_SERVER__ALLOW_PLAIN_HTTP=true to acknowledge", cfg.Server.Addr))
	}
	return cfg, warnings, nil
}

// sectionOf returns the first level of a field template, such as STORES.
func sectionOf(tmpl string) string {
	s, _, _ := strings.Cut(tmpl, "__")
	return s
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
		b, err := gen("RUMBUFS_LOG_HMAC_KEY")
		if err != nil {
			return err
		}
		c.LogHMACKey = Secret{b: b}
	}
	for _, r := range []struct {
		name string
		dst  *Ring
	}{{"RUMBUFS_SIGNING_KEYS", &c.SigningKeys}, {"RUMBUFS_CURSOR_KEY", &c.CursorKeys}} {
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

func (l *loader) buildStores() ([]string, error) {
	c := l.cfg
	if len(l.stores) == 0 {
		return nil, errors.New("at least one store is required: set stores.<name> in the config file or RUMBUFS_STORES__<NAME>__* variables")
	}
	names := make([]string, 0, len(l.stores))
	for n := range l.stores {
		names = append(names, n)
	}
	sort.Strings(names)
	c.Stores = map[string]Store{}
	var warnings []string
	for _, name := range names {
		p := l.stores[name]
		ref := func(f string) string { return l.ref("STORES", name, f) }
		if !p.seen["PRESET"] {
			return nil, fmt.Errorf("%s is required (one of %s)", ref("PRESET"), strings.Join(backend.PresetNames(), ", "))
		}
		for _, f := range []string{"BUCKET", "REGION", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY"} {
			if !p.seen[f] {
				return nil, fmt.Errorf("%s is required", ref(f))
			}
		}
		for _, e := range []struct{ field, value string }{{"ENDPOINT", p.Endpoint}, {"PRESIGN_ENDPOINT", p.PresignEndpoint}} {
			if strings.HasPrefix(e.value, "http://") && !c.Dev {
				return nil, fmt.Errorf("%s: plain-HTTP endpoints are only allowed in dev mode (RUMBUFS_DEV=true)", ref(e.field))
			}
		}
		st := p.Store
		st.Caps, _ = backend.Preset(st.Preset)
		for flag, v := range p.flags {
			st.Caps.SetFlag(flag, v)
		}
		if st.Checksums == "" {
			st.Checksums = "when_required"
		}
		if st.MaxConnections == 0 {
			st.MaxConnections = 64
		}
		if !p.seen["SWEEP_MULTIPART"] {
			st.SweepMultipart = true
		}
		for i, yr := range p.rules {
			// Such a rule would look like protection and never match a file.
			if m, err := key.ParsePrefix(yr.rule.Match); err == nil && !st.Caps.KeepsApart(m) {
				return nil, yamlErr(fmt.Sprintf("stores.%s.rules[%d].match", name, i+1), yr.lines["match"], `this store has no names with "//" or "\": it reads them as "/"`)
			}
		}
		pol, pw, err := buildPolicy(name, p.def, p.rules)
		if err != nil {
			return nil, err
		}
		st.Policy = pol
		warnings = append(warnings, pw...)
		c.Stores[name] = st
	}
	return warnings, nil
}

func (l *loader) buildAPIKeys() ([]string, error) {
	c := l.cfg
	c.APIKeys = map[string]auth.Entry{}
	names := make([]string, 0, len(l.keys))
	for n := range l.keys {
		names = append(names, n)
	}
	sort.Strings(names)
	storeNames := make([]string, 0, len(c.Stores))
	for n := range c.Stores {
		storeNames = append(storeNames, n)
	}
	sort.Strings(storeNames)
	var warnings []string
	ids := map[string]string{}
	for _, n := range names {
		p := l.keys[n]
		ref := func(f string) string { return l.ref("API_KEYS", n, f) }
		for _, f := range []string{"HASH", "SCOPES", "PREFIXES"} {
			if !p.seen[f] {
				return nil, fmt.Errorf("%s is required", ref(f))
			}
		}
		if prev, dup := ids[p.entry.ID]; dup {
			return nil, fmt.Errorf("%s: same key id as %s", ref("HASH"), prev)
		}
		ids[p.entry.ID] = ref("HASH")
		e := p.entry
		switch {
		case !p.seen["STORES"] && len(storeNames) > 1:
			return nil, fmt.Errorf("%s is required when more than one store is configured", ref("STORES"))
		case !p.seen["STORES"]:
			e.Stores = []string{storeNames[0]}
		case !e.AllStores:
			for i, s := range e.Stores {
				if _, ok := c.Stores[s]; !ok {
					return nil, fmt.Errorf("%s element %d is not a configured store (configured: %s)", ref("STORES"), i+1, strings.Join(storeNames, ", "))
				}
			}
		}
		for i, pf := range e.Prefixes {
			if !strings.HasSuffix(pf, "/") {
				warnings = append(warnings, fmt.Sprintf(
					`%s element %d has no trailing /, got %q; a prefix is a byte prefix, so "a" also matches "ab"`,
					ref("PREFIXES"), i+1, pf))
			}
		}
		c.APIKeys[n] = e
	}
	return warnings, nil
}

// withoutPath returns why a file could not be read. A path is a value of the
// configuration, and someone may have put a secret in its place.
func withoutPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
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
