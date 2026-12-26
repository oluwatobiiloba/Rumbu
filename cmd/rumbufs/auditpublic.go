package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/publicaudit"
)

const auditPublicUsage = "usage: rumbufs audit-public [--config <path>] [--json] [--] <store> [<prefix>]\n"

// publicObject and publicSummary are the two kinds of line of --json (ADR 0018
// section 1). Their names and values are permanent.
type publicObject struct {
	V                    int    `json:"v"`
	Type                 string `json:"type"`
	Key                  string `json:"key"`
	State                string `json:"state"`
	Reason               string `json:"reason,omitempty"`
	Classification       string `json:"classification"`
	ClassificationSource string `json:"classification_source"`
	KeyType              string `json:"key_type"`
	NeedsReview          bool   `json:"needs_review"`
	Size                 int64  `json:"size"`
	LastModified         string `json:"last_modified"`
}

type publicSummary struct {
	V           int    `json:"v"`
	Type        string `json:"type"`
	Checked     int    `json:"checked"`
	Public      int    `json:"public"`
	PublicPII   int    `json:"public_pii"`
	Blocked     int    `json:"blocked"`
	Forged      int    `json:"forged"`
	NeedsReview int    `json:"needs_review"`
	Skipped     int    `json:"skipped"`
	Gone        int    `json:"gone"`
	Complete    bool   `json:"complete"`
}

// blockReason names why a stamped object is not served, with the code the API
// uses for the same refusal.
func blockReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, access.ErrVisibilityAboveCeiling):
		return "visibility_above_ceiling"
	case errors.Is(err, access.ErrSensitiveCannotBePublic):
		return "sensitive_cannot_be_public"
	case errors.Is(err, access.ErrPublicPIINeedsOpaqueKey):
		return "public_pii_needs_opaque_key"
	}
	return "unknown"
}

func newPublicObject(o publicaudit.Object) publicObject {
	state := "public"
	if o.Block != nil {
		state = "blocked"
	}
	return publicObject{
		V: 1, Type: "object", Key: o.Key.Raw(), State: state, Reason: blockReason(o.Block),
		Classification: o.Class.String(), ClassificationSource: o.Source.String(), KeyType: string(o.KeyType),
		NeedsReview: o.NeedsReview(), Size: o.Size, LastModified: o.LastModified.UTC().Format(time.RFC3339),
	}
}

func newPublicSummary(c publicaudit.Counts, complete bool) publicSummary {
	return publicSummary{
		V: 1, Type: "summary", Checked: c.Checked, Public: c.Public, PublicPII: c.PublicPII, Blocked: c.Blocked,
		Forged: c.Forged, NeedsReview: c.NeedsReview, Skipped: c.Skipped, Gone: c.Gone, Complete: complete,
	}
}

// printableName returns a name as it is, or in quotes when it holds a character
// that a terminal would act on or not show. Others can choose these names.
func printableName(s string) string {
	if strings.ContainsFunc(s, unseen) {
		return strconv.QuoteToASCII(s)
	}
	if strings.HasPrefix(s, `"`) || strings.TrimSpace(s) != s {
		return strconv.Quote(s)
	}
	return s
}

// unseen reports a character that a reader of the report could miss: control
// characters, spaces other than U+0020, and letters and marks that show nothing.
func unseen(r rune) bool {
	return !unicode.IsGraphic(r) || (unicode.IsSpace(r) && r != ' ') || r == '\u2800' ||
		unicode.In(r, unicode.Zs, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) && r != ' '
}

// auditPublic runs `rumbufs audit-public`. stdout gets the report. Nothing on
// stderr names a file, the store's address or a credential.
func auditPublic(ctx context.Context, args, environ []string, stdout, stderr io.Writer, hooks serveHooks) int {
	cfgPath, on, names, help, ok := splitArgs(args, "--json")
	if help {
		_, _ = fmt.Fprint(stdout, auditPublicUsage)
		return exitOK
	}
	if !ok || len(names) < 1 || len(names) > 2 {
		_, _ = fmt.Fprint(stderr, auditPublicUsage)
		return exitUsage
	}
	var prefix key.Prefix
	if len(names) == 2 {
		p, err := key.ParsePrefix(names[1])
		if err != nil || p.IsReserved() {
			_, _ = fmt.Fprintln(stderr, "rumbufs: invalid prefix")
			return exitUsage
		}
		prefix = p
	}
	cfg, err := loadConfig(cfgPath, environ)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rumbufs: %v\n", err)
		return exitFailure
	}
	sc, found := cfg.Stores[names[0]]
	if !found {
		_, _ = fmt.Fprintln(stderr, "rumbufs: unknown store")
		return exitUsage
	}
	newBackend := hooks.newBackend
	if newBackend == nil {
		newBackend = newS3
	}
	be, err := newBackend(names[0], sc)
	if err != nil {
		// The driver's error may carry an endpoint; say only that it failed.
		_, _ = fmt.Fprintln(stderr, "rumbufs: audit-public: cannot create the backend")
		return exitFailure
	}
	if c, ok := be.(interface{ Close() }); ok {
		defer c.Close()
	}

	out := bufio.NewWriter(stdout)
	asJSON := on["--json"]
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	counts, err := publicaudit.Scan(ctx, be, sc.Policy, prefix, func(o publicaudit.Object) error {
		row := newPublicObject(o)
		if asJSON {
			return enc.Encode(row)
		}
		reason := row.Reason
		if reason == "" {
			reason = "-"
		}
		_, err := fmt.Fprintf(out, "%-7s  %-9s  %-7s  %-9s  %-27s  %s\n",
			row.State, row.Classification, row.ClassificationSource, row.KeyType, reason, printableName(row.Key))
		return err
	})
	if asJSON {
		err = errors.Join(err, enc.Encode(newPublicSummary(counts, err == nil)))
	}
	if werr := out.Flush(); werr != nil {
		_, _ = fmt.Fprintln(stderr, "rumbufs: audit-public: the report could not be written")
		return exitFailure
	}
	if !asJSON {
		_, _ = fmt.Fprintf(stderr, "checked %d files: %d public (%d of class pii), %d blocked, %d with a forged key mark; %d names skipped, %d files gone since the listing\n",
			counts.Checked, counts.Public, counts.PublicPII, counts.Blocked, counts.Forged, counts.Skipped, counts.Gone)
	}
	switch {
	case errors.Is(err, publicaudit.ErrListing):
		_, _ = fmt.Fprintln(stderr, "rumbufs: audit-public: incomplete: listing_broken")
		return exitFailure
	case err != nil:
		// Only a fixed word: a driver error can carry an endpoint.
		_, _ = fmt.Fprintf(stderr, "rumbufs: audit-public: incomplete: %s\n", backendResult(err))
		return exitFailure
	case counts.NeedsReview > 0:
		_, _ = fmt.Fprintf(stderr, "%d files need a look\n", counts.NeedsReview)
		return exitDifference
	}
	return exitOK
}
