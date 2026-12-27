package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/config"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

const probeUsage = "usage: rumbufs probe [--config <path>] <store>\n"

// probeRow is one capability flag: what the store declares and what it did.
type probeRow struct {
	Flag           string
	Preset, Probed bool
	Reason         string // a fixed word, set only when Probed is false
}

// errProbeCleanup marks a cleanup that could not delete everything it wrote.
var errProbeCleanup = errors.New("probe cleanup incomplete")

// parseProbeArgs accepts [--config <path>|--config=<path>] and one store
// name, in any order. help is true for -h or --help.
func parseProbeArgs(args []string) (cfgPath, store string, help, ok bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			return "", "", true, true
		case a == "--config":
			if i+1 >= len(args) || args[i+1] == "" || cfgPath != "" {
				return "", "", false, false
			}
			i++
			cfgPath = args[i]
		case strings.HasPrefix(a, "--config="):
			if len(a) == len("--config=") || cfgPath != "" {
				return "", "", false, false
			}
			cfgPath = strings.TrimPrefix(a, "--config=")
		case strings.HasPrefix(a, "-") || store != "":
			return "", "", false, false
		default:
			store = a
		}
	}
	return cfgPath, store, false, store != ""
}

// loadConfig reads the configuration from the environment and the optional
// --config file, the way every command that needs it does.
func loadConfig(cfgPath string, environ []string) (*config.Config, error) {
	host, _ := os.Hostname()
	cfg, _, err := config.Load(config.Sources{Environ: environ, ReadFile: os.ReadFile, Hostname: host, ConfigFile: cfgPath})
	return cfg, err
}

func probe(ctx context.Context, args, environ []string, stdout, stderr io.Writer, hooks serveHooks) int {
	cfgPath, store, help, ok := parseProbeArgs(args)
	if help {
		_, _ = fmt.Fprint(stdout, probeUsage)
		return exitOK
	}
	if !ok {
		_, _ = fmt.Fprint(stderr, probeUsage)
		return exitUsage
	}
	cfg, err := loadConfig(cfgPath, environ)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rumbufs: %v\n", err)
		return exitFailure
	}
	sc, found := cfg.Stores[store]
	if !found {
		_, _ = fmt.Fprint(stderr, probeUsage)
		return exitUsage
	}
	newBackend := hooks.newBackend
	if newBackend == nil {
		newBackend = newS3
	}
	be, err := newBackend(store, sc)
	if err != nil {
		// The driver's error may carry an endpoint; say only that it failed.
		_, _ = fmt.Fprintln(stderr, "rumbufs: probe: cannot create the backend")
		return exitFailure
	}
	if c, ok := be.(interface{ Close() }); ok {
		defer c.Close()
	}

	rows, err := runProbe(ctx, be, sc.Caps)
	code := exitOK
	differs := false
	for _, r := range rows {
		_, _ = fmt.Fprintf(stdout, "%s %t %t\n", r.Flag, r.Preset, r.Probed)
		if r.Probed != r.Preset {
			differs = true
		}
		if !r.Probed {
			_, _ = fmt.Fprintf(stderr, "%s: %s\n", r.Flag, r.Reason)
		}
	}
	if differs {
		code = exitDifference
	}
	if err != nil {
		// Only a fixed word: a driver error can carry an endpoint.
		var word string
		if errors.Is(err, errProbeCleanup) {
			word = "cleanup_incomplete"
		} else {
			word = backendResult(err)
		}
		_, _ = fmt.Fprintf(stderr, "rumbufs: probe: %s\n", word)
		code = max(code, exitFailure)
	}
	return code
}

// probeRun is the state shared by the checks of one run.
type probeRun struct {
	be      backend.Backend
	prefix  string // the run prefix, ending in "/"
	written []key.Key
}

const probeMeta = "rumbufs-probe"

// newKey builds a key under the run prefix and records it for cleanup.
func (r *probeRun) newKey(name string) (key.Key, error) {
	k, err := key.Parse(r.prefix + name)
	if err != nil {
		return key.Key{}, err
	}
	r.written = append(r.written, k)
	return k, nil
}

func (r *probeRun) put(ctx context.Context, name, body string, meta map[string]string) (key.Key, error) {
	k, err := r.newKey(name)
	if err != nil {
		return key.Key{}, err
	}
	_, err = r.be.Put(ctx, k, strings.NewReader(body), int64(len(body)), backend.PutOptions{ContentType: "text/plain", Metadata: meta})
	return k, err
}

// transient reports an error that says nothing about the flag: the store was
// unreachable, throttled or the run was cancelled.
func transient(err error) bool {
	return errors.Is(err, backend.ErrUnavailable) || errors.Is(err, backend.ErrThrottled) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// verdict is a check's result: ok, or a reason word for a false flag. A
// non-nil error means no verdict was possible.
type verdict struct {
	ok     bool
	reason string
}

func pass() (verdict, error)              { return verdict{ok: true}, nil }
func fail(reason string) (verdict, error) { return verdict{reason: reason}, nil }
func blocked(err error) (verdict, error)  { return verdict{}, err }

// opErr maps an error from the operation under test: transient errors block
// the verdict, anything else is a false flag with the given reason.
func opErr(err error, reason string) (verdict, error) {
	if transient(err) {
		return blocked(err)
	}
	return fail(reason)
}

var probeChecks = map[string]func(context.Context, *probeRun) (verdict, error){
	"conditional_copy":      checkConditionalCopy,
	"conditional_put":       checkConditionalPut,
	"copy_replace_metadata": checkCopyReplaceMetadata,
	"double_slash":          checkDoubleSlash,
	"leading_slash":         checkLeadingSlash,
	"list_continuation":     checkListContinuation,
	"presign":               checkPresign,
	"server_side_copy":      checkServerSideCopy,
}

// runProbe runs every check against be and compares it with declared. It
// removes what it wrote. The rows are returned even when only the cleanup
// failed (the error then wraps errProbeCleanup); on any other error there
// are no rows.
func runProbe(ctx context.Context, be backend.Backend, declared backend.Capabilities) ([]probeRow, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}
	run := &probeRun{be: be, prefix: ".rumbufs/probe/" + id.String() + "/"}

	rows := make([]probeRow, 0, len(backend.FlagNames()))
	var runErr error
	for _, name := range backend.FlagNames() {
		v, err := probeChecks[name](ctx, run)
		if err != nil {
			runErr = err
			break
		}
		want, _ := declared.Flag(name)
		rows = append(rows, probeRow{Flag: name, Preset: want, Probed: v.ok, Reason: v.reason})
	}

	cleanErr := run.cleanup()
	switch {
	case runErr != nil && cleanErr != nil:
		return nil, errors.Join(runErr, cleanErr)
	case runErr != nil:
		return nil, runErr
	case cleanErr != nil:
		return rows, cleanErr
	}
	return rows, nil
}

// cleanup deletes every key written, then anything left under the run prefix.
// It uses its own context so a cancelled run still cleans up.
func (r *probeRun) cleanup() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	failed := false
	del := func(k key.Key) {
		if err := r.be.Delete(ctx, k); err != nil && !errors.Is(err, backend.ErrNotFound) {
			failed = true
		}
	}
	for _, k := range r.written {
		del(k)
	}
	if p, err := key.ParsePrefix(r.prefix); err == nil {
		for token, pages := "", 0; pages < 100; pages++ {
			page, err := r.be.List(ctx, backend.ListOptions{Prefix: p, Token: token, MaxKeys: 100})
			if err != nil {
				break // List is unavailable or broken: the deletes above stand.
			}
			for _, o := range page.Objects {
				if k, err := key.Parse(o.Key); err == nil {
					del(k)
				}
			}
			if !page.Truncated || page.NextToken == "" {
				break
			}
			token = page.NextToken
		}
	}
	if failed {
		return errProbeCleanup
	}
	return nil
}

func readAll(ctx context.Context, be backend.Backend, k key.Key) (string, error) {
	o, err := be.Get(ctx, k, backend.GetOptions{})
	if err != nil {
		return "", err
	}
	defer func() { _ = o.Body.Close() }()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, io.LimitReader(o.Body, 1<<20)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// checkListContinuation walks three objects at MaxKeys 1.
func checkListContinuation(ctx context.Context, r *probeRun) (verdict, error) {
	for _, n := range []string{"list/a", "list/b", "list/c"} {
		if _, err := r.put(ctx, n, n, nil); err != nil {
			return blocked(err)
		}
	}
	p, err := key.ParsePrefix(r.prefix + "list/")
	if err != nil {
		return blocked(err)
	}
	seen := map[string]int{}
	var firstToken, secondFirst string
	token := ""
	for page := 0; page < 6; page++ {
		got, err := r.be.List(ctx, backend.ListOptions{Prefix: p, Token: token, MaxKeys: 1})
		if err != nil {
			return opErr(err, "list_failed")
		}
		if len(got.Objects) > 1 {
			return fail("page_too_large")
		}
		for _, o := range got.Objects {
			seen[o.Key]++
		}
		if page == 1 && len(got.Objects) == 1 {
			secondFirst = got.Objects[0].Key
		}
		if !got.Truncated {
			break
		}
		if got.NextToken == "" {
			return fail("no_token")
		}
		if page == 0 {
			firstToken = got.NextToken
		}
		token = got.NextToken
	}
	if len(seen) != 3 {
		return fail("missing_objects")
	}
	for _, n := range seen {
		if n != 1 {
			return fail("repeated_objects")
		}
	}
	replay, err := r.be.List(ctx, backend.ListOptions{Prefix: p, Token: firstToken, MaxKeys: 1})
	if err != nil {
		return opErr(err, "replay_failed")
	}
	if len(replay.Objects) != 1 || replay.Objects[0].Key != secondFirst {
		return fail("replay_differs")
	}
	return pass()
}

// checkServerSideCopy copies an object and compares the bytes.
func checkServerSideCopy(ctx context.Context, r *probeRun) (verdict, error) {
	src, err := r.put(ctx, "copy/src", "rumbufs probe body", nil)
	if err != nil {
		return blocked(err)
	}
	info, err := r.be.Head(ctx, src, backend.Conditions{})
	if err != nil {
		return blocked(err)
	}
	dst, err := r.newKey("copy/dst")
	if err != nil {
		return blocked(err)
	}
	if _, err := r.be.Copy(ctx, src, dst, backend.CopyOptions{Headers: info.Headers(), Metadata: info.Metadata, Preserve: info.Preserve}); err != nil {
		return opErr(err, "copy_failed")
	}
	body, err := readAll(ctx, r.be, dst)
	if err != nil {
		return opErr(err, "read_failed")
	}
	if body != "rumbufs probe body" {
		return fail("bytes_differ")
	}
	return pass()
}

var probeHeaders = backend.ContentHeaders{
	ContentType:        "text/plain",
	CacheControl:       "max-age=60",
	ContentDisposition: `attachment; filename="probe.txt"`,
	ContentEncoding:    "gzip",
	ContentLanguage:    "en-GB",
	Expires:            "Wed, 21 Oct 2037 07:28:00 GMT",
}

// sameHeaders reports whether a store kept the headers it was sent. It may
// write them its own way: case and spaces, a charset, or another date format.
func sameHeaders(got, sent backend.ContentHeaders) bool {
	same := func(a, b string) bool {
		return strings.EqualFold(strings.ReplaceAll(a, " ", ""), strings.ReplaceAll(b, " ", ""))
	}
	at, err1 := http.ParseTime(got.Expires)
	bt, err2 := http.ParseTime(sent.Expires)
	return sameType(got.ContentType, sent.ContentType) && same(got.CacheControl, sent.CacheControl) &&
		same(got.ContentDisposition, sent.ContentDisposition) && same(got.ContentEncoding, sent.ContentEncoding) &&
		same(got.ContentLanguage, sent.ContentLanguage) && err1 == nil && err2 == nil && at.Equal(bt)
}

// sameType compares two media types without their parameters.
func sameType(a, b string) bool {
	a, _, _ = strings.Cut(a, ";")
	b, _, _ = strings.Cut(b, ";")
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func metaIs(m map[string]string, want string) bool {
	return m[probeMeta] == want
}

// checkCopyReplaceMetadata sets all six headers with a Copy, then copies the
// object onto itself with new metadata and the headers read back by a HEAD.
func checkCopyReplaceMetadata(ctx context.Context, r *probeRun) (verdict, error) {
	src, err := r.put(ctx, "meta/src", "x", nil)
	if err != nil {
		return blocked(err)
	}
	dst, err := r.newKey("meta/dst")
	if err != nil {
		return blocked(err)
	}
	if _, err := r.be.Copy(ctx, src, dst, backend.CopyOptions{Headers: probeHeaders, Metadata: map[string]string{probeMeta: "one"}}); err != nil {
		return opErr(err, "copy_failed")
	}
	first, err := r.be.Head(ctx, dst, backend.Conditions{})
	if err != nil {
		return opErr(err, "head_failed")
	}
	if !sameHeaders(first.Headers(), probeHeaders) || !metaIs(first.Metadata, "one") {
		return fail("headers_not_set")
	}
	if _, err := r.be.Copy(ctx, dst, dst, backend.CopyOptions{Headers: first.Headers(), Metadata: map[string]string{probeMeta: "two"}, Preserve: first.Preserve}); err != nil {
		return opErr(err, "self_copy_failed")
	}
	second, err := r.be.Head(ctx, dst, backend.Conditions{})
	if err != nil {
		return opErr(err, "head_failed")
	}
	if !sameHeaders(second.Headers(), probeHeaders) {
		return fail("headers_lost")
	}
	if !metaIs(second.Metadata, "two") {
		return fail("metadata_not_replaced")
	}
	return pass()
}

// checkConditionalCopy overwrites the source, then copies with the stale
// ETag. The store must refuse and leave the metadata alone.
func checkConditionalCopy(ctx context.Context, r *probeRun) (verdict, error) {
	src, err := r.put(ctx, "cond/obj", "first", map[string]string{probeMeta: "one"})
	if err != nil {
		return blocked(err)
	}
	old, err := r.be.Head(ctx, src, backend.Conditions{})
	if err != nil {
		return blocked(err)
	}
	if _, err := r.put(ctx, "cond/obj", "second", map[string]string{probeMeta: "one"}); err != nil {
		return blocked(err)
	}
	_, err = r.be.Copy(ctx, src, src, backend.CopyOptions{IfMatch: old.ETag, Headers: old.Headers(), Metadata: map[string]string{probeMeta: "two"}, Preserve: old.Preserve})
	switch {
	case err == nil:
		return fail("precondition_ignored")
	case !errors.Is(err, backend.ErrPreconditionFailed):
		return opErr(err, "unexpected_error")
	}
	after, err := r.be.Head(ctx, src, backend.Conditions{})
	if err != nil {
		return opErr(err, "head_failed")
	}
	if !metaIs(after.Metadata, "one") {
		return fail("metadata_changed")
	}
	return pass()
}

// staleETag has the form of an ETag and is the tag of no object the probe
// writes.
const staleETag = `"00000000000000000000000000000000"`

// checkConditionalPut writes an object, then writes the same key again with
// If-None-Match: * and with an If-Match that names another object. The store
// must refuse both and keep the first object: RumbuFS sends the one for a new key
// and the other for one that exists. The probe uses a single Put: the flag covers CompleteMultipart too, and a
// multipart probe would need a part of at least 5 MiB.
func checkConditionalPut(ctx context.Context, r *probeRun) (verdict, error) {
	k, err := r.put(ctx, "condput/obj", "first", nil)
	if err != nil {
		return blocked(err)
	}
	body := "second"
	for _, c := range []struct {
		cond    backend.WriteCondition
		ignored string
	}{
		{backend.WriteCondition{IfNoneMatch: true}, "precondition_ignored"},
		{backend.WriteCondition{IfMatch: staleETag}, "if_match_ignored"},
	} {
		_, err = r.be.Put(ctx, k, strings.NewReader(body), int64(len(body)), backend.PutOptions{ContentType: "text/plain", Cond: c.cond})
		switch {
		case err == nil:
			return fail(c.ignored)
		case !errors.Is(err, backend.ErrPreconditionFailed):
			return opErr(err, "unexpected_error")
		}
	}
	got, err := r.be.Get(ctx, k, backend.GetOptions{})
	if err != nil {
		return opErr(err, "get_failed")
	}
	defer func() { _ = got.Body.Close() }()
	data := make([]byte, len("first"))
	if _, err := io.ReadFull(got.Body, data); err != nil {
		return opErr(err, "get_failed")
	}
	if got.Info.Size != int64(len(data)) || string(data) != "first" {
		return fail("object_changed")
	}
	return pass()
}

// checkLeadingSlash and checkDoubleSlash ask for one object under other
// spellings of its name. They only read those: on a store that keeps them
// apart, a write would leave the probe prefix.
func checkLeadingSlash(ctx context.Context, r *probeRun) (verdict, error) {
	return checkSpellings(ctx, r, "/"+r.prefix+"names/a/b")
}

func checkDoubleSlash(ctx context.Context, r *probeRun) (verdict, error) {
	return checkSpellings(ctx, r, r.prefix+"names/a//b", r.prefix+`names/a\b`)
}

func checkSpellings(ctx context.Context, r *probeRun, spellings ...string) (verdict, error) {
	if _, err := r.put(ctx, "names/a/b", "x", nil); err != nil {
		return blocked(err)
	}
	for _, s := range spellings {
		k, err := key.Parse(s)
		if err != nil {
			return blocked(err)
		}
		switch _, err := r.be.Head(ctx, k, backend.Conditions{}); {
		case err == nil:
			return fail("same_object")
		case !errors.Is(err, backend.ErrNotFound):
			return opErr(err, "head_failed")
		}
	}
	return pass()
}

// probeClient sends presigned requests the way a browser does: without
// credentials, and without following a redirect.
var probeClient = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

const probePresignTTL = 5 * time.Minute

// sendPresigned sends p and returns the status and the start of the body. Its
// errors hold no URL: an unreachable store is backend.ErrUnavailable.
func sendPresigned(ctx context.Context, p backend.PresignedRequest, headers map[string]string, body string) (int, string, error) {
	unreachable := &backend.Error{Op: "Presign", Kind: backend.ErrUnavailable}
	req, err := http.NewRequestWithContext(ctx, p.Method, p.URL, strings.NewReader(body))
	if err != nil {
		return 0, "", unreachable
	}
	for n, v := range headers {
		req.Header.Set(n, v)
	}
	res, err := probeClient.Do(req)
	if err != nil {
		return 0, "", unreachable
	}
	defer func() { _ = res.Body.Close() }()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, io.LimitReader(res.Body, 64<<10)); err != nil {
		return 0, "", unreachable
	}
	// 501 is an answer: a store may not know a header it was sent.
	if (res.StatusCode >= 500 && res.StatusCode != http.StatusNotImplemented) || res.StatusCode == http.StatusTooManyRequests {
		return 0, "", unreachable
	}
	return res.StatusCode, buf.String(), nil
}

// copySource names the probe's object from as the source of a copy, given the
// presigned URL of its object to. A store that took that header unsigned would
// let the holder of a URL read the whole bucket.
func (r *probeRun) copySource(presigned, to, from string) (string, error) {
	u, err := url.Parse(presigned)
	if err != nil {
		return "", errors.New("the presigned URL does not parse")
	}
	base := strings.TrimSuffix(u.Path, r.prefix+to)
	if base == "/" { // the bucket is in the host name.
		bucket, _, _ := strings.Cut(u.Host, ".")
		base += bucket + "/"
	}
	return base + r.prefix + from, nil
}

// checkPresign uploads and downloads through presigned requests, then tries
// to change what was signed. The store must refuse every change: RumbuFS signs
// the visibility and the class of a direct upload (S1, ADR 0011 section 4).
// The objects lie under the probe prefix, which no route serves.
func checkPresign(ctx context.Context, r *probeRun) (verdict, error) {
	const body = "rumbufs probe body"
	meta := backend.Meta{Visibility: backend.Private, Class: backend.ClassPII}.Encode()
	const visibility = "x-amz-meta-rumbufs-visibility"

	k, err := r.newKey("presign/obj")
	if err != nil {
		return blocked(err)
	}
	opts := backend.PutOptions{ContentType: "text/plain", Metadata: meta}
	put, err := r.be.PresignPut(ctx, k, opts, probePresignTTL)
	if err != nil {
		return opErr(err, "sign_failed")
	}
	status, _, err := sendPresigned(ctx, put, put.Headers, body)
	if err != nil {
		return blocked(err)
	}
	if status < 200 || status > 299 {
		return fail("put_refused")
	}
	info, err := r.be.Head(ctx, k, backend.Conditions{})
	if err != nil {
		return opErr(err, "head_failed")
	}
	if got := backend.DecodeMeta(info.Metadata); got.Visibility != backend.Private || got.Class != backend.ClassPII || !sameType(info.ContentType, "text/plain") {
		return fail("metadata_not_stored")
	}
	get, err := r.be.PresignGet(ctx, k, backend.PresignGetOptions{}, probePresignTTL)
	if err != nil {
		return opErr(err, "sign_failed")
	}
	status, got, err := sendPresigned(ctx, get, get.Headers, "")
	if err != nil {
		return blocked(err)
	}
	if status != http.StatusOK {
		return fail("get_refused")
	}
	if got != body {
		return fail("bytes_differ")
	}

	k, err = r.newKey("presign/tampered")
	if err != nil {
		return blocked(err)
	}
	if put, err = r.be.PresignPut(ctx, k, opts, probePresignTTL); err != nil {
		return opErr(err, "sign_failed")
	}
	source, err := r.copySource(put.URL, "presign/tampered", "presign/obj")
	if err != nil {
		return blocked(err)
	}
	for _, change := range []func(map[string]string){
		func(h map[string]string) { h[visibility] = "public" },
		func(h map[string]string) { delete(h, visibility) },
		func(h map[string]string) { h["x-amz-acl"] = "public-read" },
		func(h map[string]string) { h["x-amz-copy-source"] = source },
	} {
		h := maps.Clone(put.Headers)
		change(h)
		status, _, err := sendPresigned(ctx, put, h, body)
		if err != nil {
			return blocked(err)
		}
		if status < 400 {
			return fail("tampered_put_accepted")
		}
		if _, err := r.be.Head(ctx, k, backend.Conditions{}); !errors.Is(err, backend.ErrNotFound) {
			if err != nil {
				return opErr(err, "head_failed")
			}
			return fail("tampered_put_stored")
		}
	}
	return pass()
}
