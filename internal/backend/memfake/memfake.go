// Package memfake is an in-memory backend.Backend with S3 semantics and test
// hooks. Transfer tests use the hooks to inject failures and to hold calls.
package memfake

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // S3 ETags are MD5; this is not a security use.
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

const (
	defaultContentType = "binary/octet-stream"
	maxListKeys        = 1000
)

type object struct {
	data         []byte
	etag         string
	lastModified time.Time
	contentType  string
	meta         map[string]string
	headers      backend.ContentHeaders // ContentType is kept in contentType
	preserve     map[string]string
}

type part struct {
	data []byte
	etag string
	sum  [md5.Size]byte
}

type upload struct {
	key       string
	opts      backend.PutOptions
	parts     map[int32]part
	initiated time.Time
}

// Fake is an in-memory backend. It is safe for concurrent use.
type Fake struct {
	mu      sync.Mutex
	objects map[string]*object
	uploads map[string]*upload
	nextID  int
	calls   []string
	fails   map[string]error
	failsN  map[string]*countedFail
	blocks  map[string]chan struct{}

	caps          backend.Capabilities
	listHook      func(backend.ListOptions, backend.ListPage) backend.ListPage
	unverified    map[string]bool
	ignoreIfM     bool
	ignorePutCond bool
	running       map[string]int
	peak          map[string]int

	base           string // where Serve listens
	acceptTampered bool
}

var _ backend.Backend = (*Fake)(nil)

// New returns an empty fake with every capability flag true.
func New() *Fake {
	return NewWithCaps(backend.Capabilities{ListContinuation: true, ServerSideCopy: true, CopyReplaceMetadata: true, ConditionalCopy: true, ConditionalPut: true, Presign: true, LeadingSlash: true, DoubleSlash: true})
}

// NewWithCaps returns an empty fake that reports caps. The fake behaves the
// same whatever caps says; the flags only steer the conformance suite.
func NewWithCaps(caps backend.Capabilities) *Fake {
	return &Fake{
		caps:       caps,
		unverified: map[string]bool{},
		running:    map[string]int{},
		peak:       map[string]int{},
		objects:    map[string]*object{},
		uploads:    map[string]*upload{},
		fails:      map[string]error{},
		failsN:     map[string]*countedFail{},
		blocks:     map[string]chan struct{}{},
	}
}

// Fail makes op record its call and return err until Fail(op, nil).
func (f *Fake) Fail(op string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.fails, op)
		return
	}
	f.fails[op] = err
}

type countedFail struct {
	err error
	n   int
}

// FailN makes the next n calls to op record themselves and return err; the
// failure then clears itself. A persistent Fail on op takes precedence.
func (f *Fake) FailN(op string, err error, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failsN[op] = &countedFail{err: err, n: n}
}

// Block makes calls to op wait until the returned release runs or the call's
// context ends, in which case the call returns ctx.Err(). release is
// idempotent.
func (f *Fake) Block(op string) (release func()) {
	ch := make(chan struct{})
	f.mu.Lock()
	f.blocks[op] = ch
	f.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { close(ch) }) }
}

// Calls returns the op names in call order.
func (f *Fake) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// AgeUploads makes every open upload look d older.
func (f *Fake) AgeUploads(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.uploads {
		u.initiated = u.initiated.Add(-d)
	}
}

// OpenUploads counts multipart uploads that are neither completed nor aborted.
func (f *Fake) OpenUploads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.uploads)
}

// Object returns copies of the stored data and metadata for a raw key.
func (f *Fake) Object(k string) (data []byte, meta map[string]string, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, found := f.objects[k]
	if !found {
		return nil, nil, false
	}
	return slices.Clone(o.data), maps.Clone(o.meta), true
}

// enter records the call, waits while the op is blocked (without the mutex),
// and returns the injected failure, if any. The returned leave must run when
// the call ends; it ends the call's count in PeakConcurrent.
func (f *Fake) enter(ctx context.Context, op string) (leave func(), err error) {
	f.mu.Lock()
	f.calls = append(f.calls, op)
	f.running[op]++
	f.peak[op] = max(f.peak[op], f.running[op])
	blk := f.blocks[op]
	f.mu.Unlock()
	leave = func() {
		f.mu.Lock()
		f.running[op]--
		f.mu.Unlock()
	}
	if blk != nil {
		select {
		case <-blk:
		case <-ctx.Done():
			return leave, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fails[op]; err != nil {
		return leave, err
	}
	if c, ok := f.failsN[op]; ok {
		if c.n--; c.n <= 0 {
			delete(f.failsN, op)
		}
		return leave, c.err
	}
	return leave, nil
}

func fail(op string, kind error, cause string) error {
	return &backend.Error{Op: op, Kind: kind, Cause: cause}
}

func readBody(op string, body io.Reader, size int64) ([]byte, error) {
	var buf bytes.Buffer
	if body != nil {
		if _, err := buf.ReadFrom(body); err != nil {
			return nil, fail(op, backend.ErrBackend, "reading body")
		}
	}
	if int64(buf.Len()) != size {
		return nil, fail(op, backend.ErrBackend, "body length differs from size")
	}
	return buf.Bytes(), nil
}

func md5Sum(b []byte) [md5.Size]byte { return md5.Sum(b) } //nolint:gosec // see import.

func quote(sum []byte) string { return `"` + hex.EncodeToString(sum) + `"` }

func (o *object) info() backend.ObjectInfo {
	return backend.ObjectInfo{
		Size:         int64(len(o.data)),
		ETag:         o.etag,
		LastModified: o.lastModified,
		ContentType:  o.contentType,
		Metadata:     maps.Clone(o.meta),

		CacheControl:       o.headers.CacheControl,
		ContentDisposition: o.headers.ContentDisposition,
		ContentEncoding:    o.headers.ContentEncoding,
		ContentLanguage:    o.headers.ContentLanguage,
		Expires:            o.headers.Expires,
		Preserve:           maps.Clone(o.preserve),
	}
}

func newObject(data []byte, etag string, o backend.PutOptions) *object {
	ct := o.ContentType
	if ct == "" {
		ct = defaultContentType
	}
	meta := make(map[string]string, len(o.Metadata))
	for k, v := range o.Metadata {
		meta[strings.ToLower(k)] = v
	}
	return &object{
		data:         data,
		etag:         etag,
		lastModified: time.Now().UTC().Truncate(time.Second),
		contentType:  ct,
		meta:         meta,
	}
}

// Head returns the object's info after applying the conditions.
func (f *Fake) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	leave, err := f.enter(ctx, "Head")
	defer leave()
	if err != nil {
		return backend.ObjectInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.objects[k.Raw()]
	if !ok {
		return backend.ObjectInfo{}, fail("Head", backend.ErrNotFound, "")
	}
	if err := check("Head", o, c); err != nil {
		return backend.ObjectInfo{}, err
	}
	return o.info(), nil
}

// Get returns the object, or one range of it, after applying the conditions.
func (f *Fake) Get(ctx context.Context, k key.Key, opts backend.GetOptions) (*backend.Object, error) {
	leave, err := f.enter(ctx, "Get")
	defer leave()
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.objects[k.Raw()]
	if !ok {
		return nil, fail("Get", backend.ErrNotFound, "")
	}
	if err := check("Get", o, opts.Conditions); err != nil {
		return nil, err
	}
	out := &backend.Object{Info: o.info()}
	body := o.data
	if start, end, ranged := parseRange(opts.Range, int64(len(o.data))); ranged {
		if start < 0 {
			return nil, fail("Get", backend.ErrRangeNotSatisfiable, "")
		}
		body = o.data[start : end+1]
		out.Range = &backend.ContentRange{Start: start, End: end, Total: int64(len(o.data))}
	}
	out.Body = io.NopCloser(bytes.NewReader(slices.Clone(body)))
	return out, nil
}

// parseRange understands bytes=a-b, bytes=a- and bytes=-n. ranged is false
// when the header is absent or unparsable (the full body is served). A
// negative start means the range is not satisfiable.
func parseRange(h string, size int64) (start, end int64, ranged bool) {
	spec, ok := strings.CutPrefix(h, "bytes=")
	if !ok {
		return 0, 0, false
	}
	a, b, ok := strings.Cut(spec, "-")
	if !ok {
		return 0, 0, false
	}
	if a == "" {
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n < 0 {
			return 0, 0, false
		}
		if n == 0 || size == 0 {
			return -1, 0, true
		}
		return max(size-n, 0), size - 1, true
	}
	first, err := strconv.ParseInt(a, 10, 64)
	if err != nil || first < 0 {
		return 0, 0, false
	}
	last := size - 1
	if b != "" {
		l, err := strconv.ParseInt(b, 10, 64)
		if err != nil || l < first {
			return 0, 0, false
		}
		last = min(l, last)
	}
	if first >= size {
		return -1, 0, true
	}
	return first, last, true
}

// check applies RFC 9110 preconditions in the order S3 does.
func check(op string, o *object, c backend.Conditions) error {
	mod := o.lastModified
	if c.IfMatch != "" {
		if !etagMatch(c.IfMatch, o.etag, false) {
			return fail(op, backend.ErrPreconditionFailed, "")
		}
	} else if !c.IfUnmodifiedSince.IsZero() && mod.After(c.IfUnmodifiedSince.Truncate(time.Second)) {
		return fail(op, backend.ErrPreconditionFailed, "")
	}
	if c.IfNoneMatch != "" {
		if etagMatch(c.IfNoneMatch, o.etag, true) {
			return &backend.Error{Op: op, Kind: backend.ErrNotModified, ETag: o.etag, LastModified: o.lastModified}
		}
	} else if !c.IfModifiedSince.IsZero() && !mod.After(c.IfModifiedSince.Truncate(time.Second)) {
		return &backend.Error{Op: op, Kind: backend.ErrNotModified, ETag: o.etag, LastModified: o.lastModified}
	}
	return nil
}

// etagMatch reports whether the header list matches etag. Comparison is
// strong; weak comparison (If-None-Match) strips a W/ prefix first.
func etagMatch(header, etag string, weak bool) bool {
	for _, tok := range strings.Split(header, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "*" {
			return true
		}
		if weak {
			tok = strings.TrimPrefix(tok, "W/")
		}
		if tok == etag {
			return true
		}
	}
	return false
}

// Put stores an object.
func (f *Fake) Put(ctx context.Context, k key.Key, body io.ReadSeeker, size int64, o backend.PutOptions) (backend.ObjectInfo, error) {
	leave, err := f.enter(ctx, "Put")
	defer leave()
	if err != nil {
		return backend.ObjectInfo{}, err
	}
	data, err := readBody("Put", body, size)
	if err != nil {
		return backend.ObjectInfo{}, err
	}
	sum := md5Sum(data)
	obj := newObject(data, quote(sum[:]), o)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkWrite("Put", k.Raw(), o.Cond); err != nil {
		return backend.ObjectInfo{}, err
	}
	f.objects[k.Raw()] = obj
	return f.result("Put", obj)
}

// checkWrite evaluates a write condition against the stored object. The caller
// holds f.mu. A fake told to ignore conditions accepts every write.
func (f *Fake) checkWrite(op, raw string, c backend.WriteCondition) error {
	if c.IsZero() || f.ignorePutCond {
		return nil
	}
	o, ok := f.objects[raw]
	if c.IfNoneMatch && ok {
		return fail(op, backend.ErrPreconditionFailed, "")
	}
	if c.IfMatch != "" && (!ok || !etagMatch(c.IfMatch, o.etag, false)) {
		return fail(op, backend.ErrPreconditionFailed, "")
	}
	return nil
}

// IgnorePutConditions makes Put and CompleteMultipart skip the condition, as
// a store without the ConditionalPut capability does.
func (f *Fake) IgnorePutConditions(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ignorePutCond = on
}

// Delete removes an object; a missing key is not an error.
func (f *Fake) Delete(ctx context.Context, k key.Key) error {
	leave, err := f.enter(ctx, "Delete")
	defer leave()
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.objects, k.Raw())
	return nil
}

// CreateMultipart starts an upload.
func (f *Fake) CreateMultipart(ctx context.Context, k key.Key, o backend.PutOptions) (string, error) {
	leave, err := f.enter(ctx, "CreateMultipart")
	defer leave()
	if err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	id := fmt.Sprintf("upload-%d", f.nextID)
	f.uploads[id] = &upload{
		key:   k.Raw(),
		opts:  backend.PutOptions{ContentType: o.ContentType, Metadata: maps.Clone(o.Metadata)},
		parts: map[int32]part{},

		initiated: time.Now().UTC(),
	}
	return id, nil
}

func (f *Fake) openUpload(op, id, k string) (*upload, error) {
	u, ok := f.uploads[id]
	if !ok || u.key != k {
		return nil, fail(op, backend.ErrNoSuchUpload, "")
	}
	return u, nil
}

// UploadPart stores one part. The minimum part size is not enforced.
func (f *Fake) UploadPart(ctx context.Context, k key.Key, uploadID string, n int32, body io.ReadSeeker, size int64) (string, error) {
	leave, err := f.enter(ctx, "UploadPart")
	defer leave()
	if err != nil {
		return "", err
	}
	data, err := readBody("UploadPart", body, size)
	if err != nil {
		return "", err
	}
	sum := md5Sum(data)
	f.mu.Lock()
	defer f.mu.Unlock()
	u, err := f.openUpload("UploadPart", uploadID, k.Raw())
	if err != nil {
		return "", err
	}
	if n < 1 || n > backend.MaxParts {
		return "", fail("UploadPart", backend.ErrBackend, "part number out of range")
	}
	p := part{data: data, etag: quote(sum[:]), sum: sum}
	u.parts[n] = p
	return p.etag, nil
}

// CompleteMultipart assembles the parts, in the order given, into an object.
func (f *Fake) CompleteMultipart(ctx context.Context, k key.Key, uploadID string, parts []backend.CompletedPart, cond backend.WriteCondition) (backend.ObjectInfo, error) {
	leave, err := f.enter(ctx, "CompleteMultipart")
	defer leave()
	if err != nil {
		return backend.ObjectInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	u, err := f.openUpload("CompleteMultipart", uploadID, k.Raw())
	if err != nil {
		return backend.ObjectInfo{}, err
	}
	if len(parts) == 0 {
		return backend.ObjectInfo{}, fail("CompleteMultipart", backend.ErrBackend, "no parts")
	}
	var data, sums []byte
	prev := int32(0)
	for _, cp := range parts {
		p, ok := u.parts[cp.Number]
		if cp.Number <= prev || !ok || p.etag != cp.ETag {
			return backend.ObjectInfo{}, fail("CompleteMultipart", backend.ErrBackend, "invalid part list")
		}
		prev = cp.Number
		data = append(data, p.data...)
		sums = append(sums, p.sum[:]...)
	}
	if err := f.checkWrite("CompleteMultipart", k.Raw(), cond); err != nil {
		return backend.ObjectInfo{}, err
	}
	total := md5Sum(sums)
	etag := `"` + hex.EncodeToString(total[:]) + "-" + strconv.Itoa(len(parts)) + `"`
	obj := newObject(data, etag, u.opts)
	f.objects[k.Raw()] = obj
	delete(f.uploads, uploadID)
	return f.result("CompleteMultipart", obj)
}

// AbortMultipart discards an upload.
func (f *Fake) AbortMultipart(ctx context.Context, k key.Key, uploadID string) error {
	leave, err := f.enter(ctx, "AbortMultipart")
	defer leave()
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.openUpload("AbortMultipart", uploadID, k.Raw()); err != nil {
		return err
	}
	delete(f.uploads, uploadID)
	return nil
}

// CheckBucket always succeeds unless a failure is injected.
func (f *Fake) CheckBucket(ctx context.Context) error {
	leave, err := f.enter(ctx, "CheckBucket")
	defer leave()
	return err
}

// result is the success return of a write. With Unverified(op, true) the
// write has happened but the caller gets ErrUnverified and no size. The
// caller holds f.mu.
func (f *Fake) result(op string, o *object) (backend.ObjectInfo, error) {
	if !f.unverified[op] {
		return o.info(), nil
	}
	return backend.ObjectInfo{ETag: o.etag, LastModified: o.lastModified},
		&backend.Error{Op: op, Kind: backend.ErrUnverified, ETag: o.etag, LastModified: o.lastModified}
}

// Capabilities returns the flags the fake was built with.
func (f *Fake) Capabilities() backend.Capabilities { return f.caps }

// SetListHook makes List pass every page through h before returning it. A
// nil h removes the hook.
func (f *Fake) SetListHook(h func(backend.ListOptions, backend.ListPage) backend.ListPage) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listHook = h
}

// PutRaw stores an object under a raw key that key.Parse may refuse, as a
// store can hold keys written by other tools.
func (f *Fake) PutRaw(raw string, data []byte, meta map[string]string) {
	sum := md5Sum(data)
	obj := newObject(slices.Clone(data), quote(sum[:]), backend.PutOptions{Metadata: meta})
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[raw] = obj
}

// Unverified makes op (Put, Copy or CompleteMultipart) succeed but return
// ErrUnverified, with ETag and LastModified set and Size 0.
func (f *Fake) Unverified(op string, on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unverified[op] = on
}

// IgnoreCopyIfMatch makes Copy skip the If-Match check, as a store without
// the ConditionalCopy capability does.
func (f *Fake) IgnoreCopyIfMatch(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ignoreIfM = on
}

// PeakConcurrent is the most calls to op that were in flight at once.
func (f *Fake) PeakConcurrent(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.peak[op]
}

// Copy copies src to dst with S3 REPLACE semantics: the content headers,
// metadata and Preserve come from o, the bytes and ETag from src.
func (f *Fake) Copy(ctx context.Context, src, dst key.Key, o backend.CopyOptions) (backend.ObjectInfo, error) {
	leave, err := f.enter(ctx, "Copy")
	defer leave()
	if err != nil {
		return backend.ObjectInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.objects[src.Raw()]
	if !ok {
		return backend.ObjectInfo{}, fail("Copy", backend.ErrNotFound, "")
	}
	if o.IfMatch != "" && !f.ignoreIfM && !etagMatch(o.IfMatch, s.etag, false) {
		return backend.ObjectInfo{}, fail("Copy", backend.ErrPreconditionFailed, "")
	}
	obj := newObject(slices.Clone(s.data), s.etag, backend.PutOptions{ContentType: o.Headers.ContentType, Metadata: o.Metadata})
	obj.headers = o.Headers
	obj.preserve = maps.Clone(o.Preserve)
	f.objects[dst.Raw()] = obj
	return f.result("Copy", obj)
}

// List returns one page in byte order. Files and folders count together
// against MaxKeys (default and cap 1000). The token is the base64url of the
// last name returned.
func (f *Fake) List(ctx context.Context, o backend.ListOptions) (backend.ListPage, error) {
	leave, err := f.enter(ctx, "List")
	defer leave()
	if err != nil {
		return backend.ListPage{}, err
	}
	var after string
	if o.Token != "" {
		raw, derr := base64.RawURLEncoding.DecodeString(o.Token)
		if derr != nil {
			return backend.ListPage{}, fail("List", backend.ErrInvalidToken, "")
		}
		after = string(raw)
	}
	limit := int(o.MaxKeys)
	if limit <= 0 || limit > maxListKeys {
		limit = maxListKeys
	}
	f.mu.Lock()
	page := f.listLocked(o, after, limit)
	hook := f.listHook
	f.mu.Unlock()
	if hook != nil {
		page = hook(o, page) // outside the lock: a hook may call the fake
	}
	return page, nil
}

// listLocked builds the page; the caller holds f.mu.
func (f *Fake) listLocked(o backend.ListOptions, after string, limit int) backend.ListPage {
	pre := o.Prefix.Raw()
	type entry struct {
		name string
		obj  *object // nil for a folder
	}
	var entries []entry
	seen := map[string]bool{}
	for name, obj := range f.objects {
		rest, ok := strings.CutPrefix(name, pre)
		if !ok {
			continue
		}
		if o.Delimiter != "" {
			if i := strings.Index(rest, o.Delimiter); i >= 0 {
				folder := pre + rest[:i+len(o.Delimiter)]
				if !seen[folder] {
					seen[folder] = true
					entries = append(entries, entry{name: folder})
				}
				continue
			}
		}
		entries = append(entries, entry{name, obj})
	}
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.name, b.name) })

	var page backend.ListPage
	n := 0
	for _, e := range entries {
		if o.Token != "" && e.name <= after {
			continue
		}
		if n == limit {
			page.Truncated = true
			break
		}
		n++
		if e.obj == nil {
			page.Prefixes = append(page.Prefixes, e.name)
		} else {
			page.Objects = append(page.Objects, backend.ListObject{
				Key: e.name, Size: int64(len(e.obj.data)), ETag: e.obj.etag, LastModified: e.obj.lastModified,
			})
		}
		page.NextToken = base64.RawURLEncoding.EncodeToString([]byte(e.name))
	}
	if !page.Truncated {
		page.NextToken = ""
	}
	return page
}
