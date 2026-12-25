package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/token"
)

// field is one settable config variable. tmpl is the name without the RUMBUFS_
// prefix, with <NAME> standing for a store or API key name. Levels are
// joined by "__"; field names use single underscores only.
type field struct {
	tmpl string
	file bool // also accepts a _FILE form (secrets)
	set  func(l *loader, name, value string) error

	// list marks a field that takes several values: a comma-separated string
	// in the environment, a YAML sequence in the config file. It is set with
	// setList, never set.
	list    bool
	setList func(l *loader, name string, vals []string) error
	// star lets a YAML file give the scalar "*" in place of a sequence.
	star bool
}

// applyEnv sets the field from one environment value.
func (f *field) applyEnv(l *loader, name, v string) error {
	if f.list {
		return f.setList(l, name, strings.Split(v, ","))
	}
	return f.set(l, name, v)
}

func scalar(tmpl string, set func(*loader, string, string) error) *field {
	return &field{tmpl: tmpl, set: set}
}

func secret(tmpl string, set func(*loader, string, string) error) *field {
	return &field{tmpl: tmpl, file: true, set: set}
}

func list(tmpl string, star bool, set func(*loader, string, []string) error) *field {
	return &field{tmpl: tmpl, list: true, star: star, setList: set}
}

var fieldList = append(baseFields, capabilityFields()...)

// capabilityFields makes one field per capability flag, so the flag names
// come from the backend package and nowhere else.
func capabilityFields() []*field {
	var out []*field
	for _, flag := range backend.FlagNames() {
		out = append(out, scalar("STORES__<NAME>__CAPABILITIES__"+strings.ToUpper(flag), func(l *loader, n, v string) error {
			var b bool
			if err := setBool(&b, v); err != nil {
				return err
			}
			l.store(n, "CAPABILITIES__"+strings.ToUpper(flag))
			l.stores[n].flags[flag] = b
			return nil
		}))
	}
	return out
}

// minSweepAge is above the 24 hours a token may live, with an hour for clocks
// that differ.
const minSweepAge = 25 * time.Hour

func setPositiveDuration(dst *time.Duration, v string) error {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fmt.Errorf("must be a duration above 0, such as 30s, got %q", v)
	}
	*dst = d
	return nil
}

func timeout(name string, dst func(*Timeouts) *time.Duration) *field {
	return scalar("SERVER__TIMEOUTS__"+name, func(l *loader, _, v string) error {
		return setPositiveDuration(dst(&l.cfg.Server.Timeouts), v)
	})
}

// setLowered sets a duration of at least one second that may only be lowered
// from its default (ADR 0012 section 5).
func setLowered(dst *time.Duration, limit time.Duration, v string) error {
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Second {
		return fmt.Errorf("must be a duration of at least 1s, such as 10m, got %q", v)
	}
	if d > limit {
		return fmt.Errorf("can only be lowered; the maximum is %s, got %q", limit, v)
	}
	*dst = d
	return nil
}

func ttlCap(name string, dst func(*token.Caps) *time.Duration) *field {
	return scalar("TOKENS__TTL_CAP__"+name, func(l *loader, _, v string) error {
		def := token.DefaultCaps()
		return setLowered(dst(&l.cfg.Tokens.Caps), *dst(&def), v)
	})
}

var baseFields = []*field{
	scalar("DEV", func(l *loader, _, v string) error { return setBool(&l.cfg.Dev, v) }),
	secret("LOG_HMAC_KEY", func(l *loader, _, v string) error { return setHMAC(&l.cfg.LogHMACKey, v) }),
	secret("SIGNING_KEYS", func(l *loader, _, v string) error { return setRing(&l.cfg.SigningKeys, v) }),
	secret("CURSOR_KEY", func(l *loader, _, v string) error { return setRing(&l.cfg.CursorKeys, v) }),

	scalar("SERVER__ADDR", func(l *loader, _, v string) error { return setAddr(&l.cfg.Server.Addr, v) }),
	scalar("SERVER__ALLOW_PLAIN_HTTP", func(l *loader, _, v string) error { return setBool(&l.cfg.Server.AllowPlainHTTP, v) }),
	scalar("SERVER__DRAIN_DELAY", func(l *loader, _, v string) error { return setDuration(&l.cfg.Server.DrainDelay, v) }),
	scalar("SERVER__SHUTDOWN_TIMEOUT", func(l *loader, _, v string) error { return setDuration(&l.cfg.Server.ShutdownTimeout, v) }),
	list("SERVER__TRUSTED_PROXIES", false, func(l *loader, _ string, vals []string) error {
		var out []netip.Prefix
		for i, v := range vals {
			p, err := parseProxy(strings.TrimSpace(v))
			if err != nil {
				return fmt.Errorf("element %d: %w", i+1, err)
			}
			out = append(out, p)
		}
		l.cfg.Server.TrustedProxies = out
		return nil
	}),
	scalar("SERVER__CLIENT_IP_HEADER", func(l *loader, _, v string) error {
		if !isToken(v) {
			return fmt.Errorf("must be a header name, got %q", v)
		}
		if strings.EqualFold(v, "Forwarded") {
			return errors.New("the Forwarded header (RFC 7239) is not supported; use X-Forwarded-For or another single-address header")
		}
		l.cfg.Server.ClientIPHeader = v
		return nil
	}),
	scalar("PUBLIC__RATE_LIMIT__PER_SECOND", func(l *loader, _, v string) error { return setRate(&l.cfg.Public.RateLimit.PerSecond, v) }),
	scalar("PUBLIC__RATE_LIMIT__BURST", func(l *loader, _, v string) error { return setInt(&l.cfg.Public.RateLimit.Burst, v) }),
	scalar("PUBLIC__RATE_LIMIT__CLIENTS", func(l *loader, _, v string) error { return setInt(&l.cfg.Public.RateLimit.Clients, v) }),
	scalar("PUBLIC__NEGATIVE_CACHE__TTL", func(l *loader, _, v string) error { return setDuration(&l.cfg.Public.NegativeTTL, v) }),
	scalar("PUBLIC__NEGATIVE_CACHE__ENTRIES", func(l *loader, _, v string) error { return setInt(&l.cfg.Public.NegativeEntries, v) }),
	ttlCap("NONE", func(c *token.Caps) *time.Duration { return &c.None }),
	ttlCap("INTERNAL", func(c *token.Caps) *time.Duration { return &c.Internal }),
	ttlCap("PII", func(c *token.Caps) *time.Duration { return &c.PII }),
	ttlCap("SENSITIVE", func(c *token.Caps) *time.Duration { return &c.Sensitive }),
	scalar("TOKENS__INTAKE_DEFAULT_TTL", func(l *loader, _, v string) error {
		return setLowered(&l.cfg.Tokens.IntakeDefaultTTL, token.DefaultTTL, v)
	}),
	scalar("TOKENS__RATE_LIMIT__PER_SECOND", func(l *loader, _, v string) error { return setRate(&l.cfg.Tokens.RateLimit.PerSecond, v) }),
	scalar("TOKENS__RATE_LIMIT__BURST", func(l *loader, _, v string) error { return setInt(&l.cfg.Tokens.RateLimit.Burst, v) }),
	scalar("TOKENS__RATE_LIMIT__CLIENTS", func(l *loader, _, v string) error { return setInt(&l.cfg.Tokens.RateLimit.Clients, v) }),
	scalar("TOKENS__UPLOAD_RATE_LIMIT__PER_SECOND", func(l *loader, _, v string) error {
		return setRate(&l.cfg.Tokens.UploadRateLimit.PerSecond, v)
	}),
	scalar("TOKENS__UPLOAD_RATE_LIMIT__BURST", func(l *loader, _, v string) error { return setInt(&l.cfg.Tokens.UploadRateLimit.Burst, v) }),
	scalar("TOKENS__UPLOAD_RATE_LIMIT__TOKENS", func(l *loader, _, v string) error { return setInt(&l.cfg.Tokens.UploadRateLimit.Clients, v) }),
	list("TOKENS__CORS_ORIGINS", true, func(l *loader, _ string, vals []string) error {
		if len(vals) == 0 {
			return errors.New("must list at least one origin, or be *")
		}
		var out []string
		for i, v := range vals {
			v = strings.TrimSpace(v)
			if v == "*" && len(vals) > 1 {
				return errors.New("* must be the only value")
			}
			if v != "*" && !isOrigin(v) {
				return fmt.Errorf("element %d is not an origin as a browser sends it, such as https://app.example.com: lower case, no path, no trailing slash and no default port", i+1)
			}
			out = append(out, v)
		}
		l.cfg.Tokens.CORSOrigins = out
		return nil
	}),
	timeout("LIST", func(t *Timeouts) *time.Duration { return &t.List }),
	timeout("OBJECT", func(t *Timeouts) *time.Duration { return &t.Object }),
	timeout("COPY", func(t *Timeouts) *time.Duration { return &t.Copy }),
	timeout("BATCH_DELETE", func(t *Timeouts) *time.Duration { return &t.BatchDelete }),
	timeout("WRITE_IDLE", func(t *Timeouts) *time.Duration { return &t.WriteIdle }),
	scalar("LOG__LEVEL", func(l *loader, _, v string) error { return setLevel(&l.cfg.Log.Level, v) }),
	scalar("AUDIT__REPLICA", func(l *loader, _, v string) error {
		if v == "" {
			return errors.New("must not be empty")
		}
		l.cfg.Audit.Replica = v
		return nil
	}),
	scalar("AUDIT__RAW_IP", func(l *loader, _, v string) error { return setBool(&l.cfg.Audit.RawIP, v) }),
	scalar("TRANSFER__BUFFER_BUDGET_MIB", func(l *loader, _, v string) error {
		if err := setInt(&l.cfg.Transfer.BufferBudgetMiB, v); err != nil {
			return err
		}
		if l.cfg.Transfer.BufferBudgetMiB < minBufferBudgetMiB {
			return fmt.Errorf("the minimum is %d (the largest part is 16 MiB and must fit in the budget), got %q", minBufferBudgetMiB, v)
		}
		return nil
	}),
	scalar("TRANSFER__MAX_CONCURRENT_UPLOADS", func(l *loader, _, v string) error { return setInt(&l.cfg.Transfer.MaxConcurrentUploads, v) }),
	scalar("TRANSFER__PART_READ_TIMEOUT", func(l *loader, _, v string) error { return setDuration(&l.cfg.Transfer.PartReadTimeout, v) }),

	scalar("SWEEPER__MAX_AGE", func(l *loader, _, v string) error {
		d, err := time.ParseDuration(v)
		if err != nil || d < minSweepAge {
			return fmt.Errorf("must be a duration of at least %s, such as 48h, got %q", minSweepAge, v)
		}
		l.cfg.Sweeper.MaxAge = d
		return nil
	}),
	scalar("SWEEPER__INTERVAL", func(l *loader, _, v string) error { return setPositiveDuration(&l.cfg.Sweeper.Interval, v) }),
	scalar("STORES__<NAME>__SWEEP_MULTIPART", func(l *loader, n, v string) error {
		return setBool(&l.store(n, "SWEEP_MULTIPART").SweepMultipart, v)
	}),
	scalar("STORES__<NAME>__PRESET", func(l *loader, n, v string) error {
		if _, ok := backend.Preset(v); !ok {
			return fmt.Errorf("must be one of %s, got %q", strings.Join(backend.PresetNames(), ", "), v)
		}
		l.store(n, "PRESET").Preset = v
		return nil
	}),
	scalar("STORES__<NAME>__CHECKSUMS", func(l *loader, n, v string) error {
		if v != "when_required" && v != "when_supported" {
			return fmt.Errorf("must be when_required or when_supported, got %q", v)
		}
		l.store(n, "CHECKSUMS").Checksums = v
		return nil
	}),
	scalar("STORES__<NAME>__DEFAULT_CLASSIFICATION", func(l *loader, n, v string) error {
		d, ok := access.ParseDefaultClass(v)
		if !ok {
			return fmt.Errorf("must be one of auto, none, internal, pii, sensitive, got %q", v)
		}
		l.store(n, "DEFAULT_CLASSIFICATION")
		l.stores[n].def = d
		return nil
	}),
	scalar("STORES__<NAME>__MAX_CONNECTIONS", func(l *loader, n, v string) error {
		return setInt(&l.store(n, "MAX_CONNECTIONS").MaxConnections, v)
	}),
	scalar("STORES__<NAME>__ENDPOINT", func(l *loader, n, v string) error {
		if err := checkEndpoint(v); err != nil {
			return err
		}
		l.store(n, "ENDPOINT").Endpoint = v
		return nil
	}),
	scalar("STORES__<NAME>__PRESIGN_ENDPOINT", func(l *loader, n, v string) error {
		if err := checkEndpoint(v); err != nil {
			return err
		}
		l.store(n, "PRESIGN_ENDPOINT").PresignEndpoint = v
		return nil
	}),
	scalar("STORES__<NAME>__ALLOW_REUSABLE_UPLOAD_URLS", func(l *loader, n, v string) error {
		return setBool(&l.store(n, "ALLOW_REUSABLE_UPLOAD_URLS").ReusableUploadURLs, v)
	}),
	scalar("STORES__<NAME>__REGION", func(l *loader, n, v string) error {
		if v == "" {
			return errors.New("must not be empty")
		}
		l.store(n, "REGION").Region = v
		return nil
	}),
	scalar("STORES__<NAME>__BUCKET", func(l *loader, n, v string) error {
		if v == "" {
			return errors.New("must not be empty")
		}
		l.store(n, "BUCKET").Bucket = v
		return nil
	}),
	scalar("STORES__<NAME>__PATH_STYLE", func(l *loader, n, v string) error {
		return setBool(&l.store(n, "PATH_STYLE").PathStyle, v)
	}),
	secret("STORES__<NAME>__ACCESS_KEY_ID", func(l *loader, n, v string) error {
		if v == "" {
			return errors.New("must not be empty")
		}
		l.store(n, "ACCESS_KEY_ID").AccessKeyID = Secret{b: []byte(v)}
		return nil
	}),
	secret("STORES__<NAME>__SECRET_ACCESS_KEY", func(l *loader, n, v string) error {
		if v == "" {
			return errors.New("must not be empty")
		}
		l.store(n, "SECRET_ACCESS_KEY").SecretAccessKey = Secret{b: []byte(v)}
		return nil
	}),

	scalar("API_KEYS__<NAME>__HASH", func(l *loader, n, v string) error {
		if strings.HasPrefix(v, "rmb_") {
			return errors.New("store the hash from `rumbufs apikey new`, not the key")
		}
		id, hash, err := auth.ParseStored(v)
		if err != nil {
			return errors.New("not a stored hash of the form <id>:sha256:<hex>")
		}
		k := l.apiKey(n)
		k.entry.ID, k.entry.Hash = id, hash
		k.seen["HASH"] = true
		return nil
	}),
	list("API_KEYS__<NAME>__SCOPES", false, func(l *loader, n string, vals []string) error {
		var scopes []auth.Scope
		for i, s := range vals {
			sc, ok := auth.ParseScope(s)
			if !ok {
				return fmt.Errorf("element %d is not a known scope", i+1)
			}
			scopes = append(scopes, sc)
		}
		if len(scopes) == 0 {
			return errors.New("must list at least one scope")
		}
		k := l.apiKey(n)
		k.entry.Scopes = scopes
		k.seen["SCOPES"] = true
		return nil
	}),
	list("API_KEYS__<NAME>__PREFIXES", true, func(l *loader, n string, vals []string) error {
		k := l.apiKey(n)
		k.seen["PREFIXES"] = true
		if len(vals) == 1 && vals[0] == "*" {
			k.entry.All, k.entry.Prefixes = true, nil
			return nil
		}
		if len(vals) == 0 {
			return errors.New("must list at least one prefix, or be *")
		}
		var out []string
		for i, p := range vals {
			switch {
			case p == "":
				return fmt.Errorf("element %d is empty", i+1)
			case p == "*":
				return errors.New("* must be the only value")
			case strings.HasPrefix(p, ".rumbufs/") || strings.HasPrefix(".rumbufs/", p):
				return fmt.Errorf("element %d is under the reserved .rumbufs/ prefix", i+1)
			}
			if _, err := key.ParsePrefix(p); err != nil {
				return fmt.Errorf("element %d is not a valid prefix: %w", i+1, err)
			}
			out = append(out, p)
		}
		k.entry.All, k.entry.Prefixes = false, out
		return nil
	}),
	list("API_KEYS__<NAME>__STORES", true, func(l *loader, n string, vals []string) error {
		k := l.apiKey(n)
		k.seen["STORES"] = true
		if len(vals) == 1 && vals[0] == "*" {
			k.entry.AllStores, k.entry.Stores = true, nil
			return nil
		}
		if len(vals) == 0 {
			return errors.New("must list at least one store, or be *")
		}
		for i, s := range vals {
			switch {
			case s == "*":
				return errors.New("* must be the only value")
			case !validName(s):
				return fmt.Errorf("element %d is not a valid store name", i+1)
			}
		}
		k.entry.AllStores, k.entry.Stores = false, slices.Clone(vals)
		return nil
	}),
}

var fieldTable = func() map[string]*field {
	m := make(map[string]*field, len(fieldList))
	for _, f := range fieldList {
		m[f.tmpl] = f
	}
	return m
}()

func setBool(dst *bool, v string) error {
	switch v {
	case "true":
		*dst = true
	case "false":
		*dst = false
	default:
		return fmt.Errorf("must be exactly true or false, got %q", v)
	}
	return nil
}

// minBufferBudgetMiB is the largest part size (ADR 0013): a part weight above
// the budget can never be acquired.
const minBufferBudgetMiB = 16

func setInt(dst *int, v string) error {
	if v == "" || strings.Trim(v, "0123456789") != "" {
		return fmt.Errorf("must be a decimal integer greater than 0, got %q", v)
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fmt.Errorf("must be a decimal integer greater than 0, got %q", v)
	}
	*dst = n
	return nil
}

func setRate(dst *float64, v string) error {
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || !(f > 0) || math.IsInf(f, 0) {
		return fmt.Errorf("must be a decimal above 0, got %q", v)
	}
	*dst = f
	return nil
}

func setDuration(dst *time.Duration, v string) error {
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return fmt.Errorf("must be a duration of at least 0, such as 20s, got %q", v)
	}
	*dst = d
	return nil
}

func setLevel(dst *slog.Level, v string) error {
	switch v {
	case "debug":
		*dst = slog.LevelDebug
	case "info":
		*dst = slog.LevelInfo
	case "warn":
		*dst = slog.LevelWarn
	case "error":
		*dst = slog.LevelError
	default:
		return fmt.Errorf("must be one of debug, info, warn, error, got %q", v)
	}
	return nil
}

func setAddr(dst *string, v string) error {
	_, port, err := net.SplitHostPort(v)
	if err == nil && port != "" {
		_, err = net.LookupPort("tcp", port) // else k1:<signing key> is an address
	}
	if err != nil || port == "" {
		return fmt.Errorf("must be host:port, got %q", v)
	}
	*dst = v
	return nil
}

// checkEndpoint accepts "" or http(s)://host[:port] with nothing else. It
// never echoes the value, which could carry a password.
func checkEndpoint(v string) error {
	if v == "" {
		return nil
	}
	bad := errors.New("must be empty or http(s)://host[:port] with no path, userinfo, query or fragment")
	if strings.ContainsAny(v, "?#@") {
		return bad
	}
	u, err := url.Parse(v)
	if err != nil || !strings.HasPrefix(v, u.Scheme+"://") || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return bad
	}
	return nil
}

// isOrigin reports whether v is an http or https origin in the one form a
// browser sends (RFC 6454 section 6.1). Any other spelling would never match
// an Origin header, so it is refused at startup and not ignored.
func isOrigin(v string) bool {
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || v != u.Scheme+"://"+u.Host {
		return false
	}
	host, port := u.Hostname(), u.Port()
	if strings.HasSuffix(u.Host, ":") || (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		return false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.String() == host
	}
	return host != "" && strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789-.") == ""
}

func setHMAC(dst *Secret, v string) error {
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return errors.New("must be standard base64")
	}
	if len(raw) < 32 {
		return errors.New("must decode to at least 32 bytes")
	}
	*dst = Secret{b: raw}
	return nil
}

func setRing(dst *Ring, v string) error {
	r, err := parseRing(v)
	if err != nil {
		return err
	}
	*dst = r
	return nil
}

// parseProxy reads a CIDR, or a bare address meaning one host, as a masked
// prefix. It never echoes the value.
func parseProxy(v string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(v); err == nil {
		if p.Addr().Is4In6() {
			// The resolver unmaps the peer, so a mapped prefix would never match.
			if p.Bits() < 96 {
				return netip.Prefix{}, errors.New("an IPv4-mapped prefix must have at least 96 bits; write the IPv4 CIDR instead")
			}
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
		}
		return p.Masked(), nil
	}
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.Prefix{}, errors.New("must be a CIDR such as 10.0.0.0/8 or a single address")
}

// isToken reports whether v is an RFC 9110 token, the form of a header name.
func isToken(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}
