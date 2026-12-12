package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// field is one settable config variable. tmpl is the name without the RUMBU_
// prefix, with <NAME> standing for a store or API key name. Levels are
// joined by "__"; field names use single underscores only.
type field struct {
	tmpl string
	file bool // also accepts a _FILE form (secrets)
	set  func(l *loader, name, value string) error
}

var fieldList = []*field{
	{"DEV", false, func(l *loader, _, v string) error { return setBool(&l.cfg.Dev, v) }},
	{"LOG_HMAC_KEY", true, func(l *loader, _, v string) error { return setHMAC(&l.cfg.LogHMACKey, v) }},
	{"SIGNING_KEYS", true, func(l *loader, _, v string) error { return setRing(&l.cfg.SigningKeys, v) }},
	{"CURSOR_KEY", true, func(l *loader, _, v string) error { return setRing(&l.cfg.CursorKeys, v) }},

	{"SERVER__ADDR", false, func(l *loader, _, v string) error { return setAddr(&l.cfg.Server.Addr, v) }},
	{"SERVER__ALLOW_PLAIN_HTTP", false, func(l *loader, _, v string) error { return setBool(&l.cfg.Server.AllowPlainHTTP, v) }},
	{"SERVER__DRAIN_DELAY", false, func(l *loader, _, v string) error { return setDuration(&l.cfg.Server.DrainDelay, v) }},
	{"SERVER__SHUTDOWN_TIMEOUT", false, func(l *loader, _, v string) error { return setDuration(&l.cfg.Server.ShutdownTimeout, v) }},
	{"LOG__LEVEL", false, func(l *loader, _, v string) error { return setLevel(&l.cfg.Log.Level, v) }},
	{"AUDIT__REPLICA", false, func(l *loader, _, v string) error {
		if v == "" {
			return errors.New("must not be empty")
		}
		l.cfg.Audit.Replica = v
		return nil
	}},
	{"AUDIT__RAW_IP", false, func(l *loader, _, v string) error { return setBool(&l.cfg.Audit.RawIP, v) }},
	{"TRANSFER__BUFFER_BUDGET_MIB", false, func(l *loader, _, v string) error {
		if err := setInt(&l.cfg.Transfer.BufferBudgetMiB, v); err != nil {
			return err
		}
		if l.cfg.Transfer.BufferBudgetMiB < minBufferBudgetMiB {
			return fmt.Errorf("the minimum is %d (the largest part is 16 MiB and must fit in the budget), got %q", minBufferBudgetMiB, v)
		}
		return nil
	}},
	{"TRANSFER__MAX_CONCURRENT_UPLOADS", false, func(l *loader, _, v string) error { return setInt(&l.cfg.Transfer.MaxConcurrentUploads, v) }},
	{"TRANSFER__PART_READ_TIMEOUT", false, func(l *loader, _, v string) error { return setDuration(&l.cfg.Transfer.PartReadTimeout, v) }},

	{"STORES__<NAME>__ENDPOINT", false, func(l *loader, n, v string) error {
		if err := checkEndpoint(v); err != nil {
			return err
		}
		l.store(n, "ENDPOINT").Endpoint = v
		return nil
	}},
	{"STORES__<NAME>__REGION", false, func(l *loader, n, v string) error {
		if v == "" {
			return errors.New("must not be empty")
		}
		l.store(n, "REGION").Region = v
		return nil
	}},
	{"STORES__<NAME>__BUCKET", false, func(l *loader, n, v string) error {
		if v == "" {
			return errors.New("must not be empty")
		}
		l.store(n, "BUCKET").Bucket = v
		return nil
	}},
	{"STORES__<NAME>__PATH_STYLE", false, func(l *loader, n, v string) error {
		return setBool(&l.store(n, "PATH_STYLE").PathStyle, v)
	}},
	{"STORES__<NAME>__ACCESS_KEY_ID", true, func(l *loader, n, v string) error {
		if v == "" {
			return errors.New("must not be empty")
		}
		l.store(n, "ACCESS_KEY_ID").AccessKeyID = Secret{b: []byte(v)}
		return nil
	}},
	{"STORES__<NAME>__SECRET_ACCESS_KEY", true, func(l *loader, n, v string) error {
		if v == "" {
			return errors.New("must not be empty")
		}
		l.store(n, "SECRET_ACCESS_KEY").SecretAccessKey = Secret{b: []byte(v)}
		return nil
	}},

	{"API_KEYS__<NAME>__HASH", false, func(l *loader, n, v string) error {
		if strings.HasPrefix(v, "rmb_") {
			return errors.New("store the hash from `rumbu apikey new`, not the key")
		}
		id, hash, err := auth.ParseStored(v)
		if err != nil {
			return errors.New("not a stored hash of the form <id>:sha256:<hex>")
		}
		k := l.apiKey(n)
		k.entry.ID, k.entry.Hash = id, hash
		k.seen["HASH"] = true
		return nil
	}},
	{"API_KEYS__<NAME>__SCOPES", false, func(l *loader, n, v string) error {
		var scopes []auth.Scope
		for i, s := range strings.Split(v, ",") {
			sc, ok := auth.ParseScope(s)
			if !ok {
				return fmt.Errorf("element %d is not a known scope", i+1)
			}
			scopes = append(scopes, sc)
		}
		k := l.apiKey(n)
		k.entry.Scopes = scopes
		k.seen["SCOPES"] = true
		return nil
	}},
	{"API_KEYS__<NAME>__PREFIXES", false, func(l *loader, n, v string) error {
		k := l.apiKey(n)
		k.seen["PREFIXES"] = true
		if v == "*" {
			k.entry.All, k.entry.Prefixes = true, nil
			return nil
		}
		var out []string
		for i, p := range strings.Split(v, ",") {
			switch {
			case p == "":
				return fmt.Errorf("element %d is empty", i+1)
			case p == "*":
				return errors.New("* must be the only value")
			case strings.HasPrefix(p, ".rumbu/") || strings.HasPrefix(".rumbu/", p):
				return fmt.Errorf("element %d is under the reserved .rumbu/ prefix", i+1)
			}
			if _, err := key.ParsePrefix(p); err != nil {
				return fmt.Errorf("element %d is not a valid prefix: %w", i+1, err)
			}
			out = append(out, p)
		}
		k.entry.All, k.entry.Prefixes = false, out
		return nil
	}},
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
