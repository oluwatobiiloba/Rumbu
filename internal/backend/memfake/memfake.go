// Package memfake is an in-memory backend.Backend with S3 semantics and test
// hooks. Transfer tests use the hooks to inject failures and to hold calls.
package memfake

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // S3 ETags are MD5; this is not a security use.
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

const defaultContentType = "binary/octet-stream"

type object struct {
	data         []byte
	etag         string
	lastModified time.Time
	contentType  string
	meta         map[string]string
}

type part struct {
	data []byte
	etag string
	sum  [md5.Size]byte
}

type upload struct {
	key   string
	opts  backend.PutOptions
	parts map[int32]part
}

// Fake is an in-memory backend. It is safe for concurrent use.
type Fake struct {
	mu      sync.Mutex
	objects map[string]*object
	uploads map[string]*upload
	nextID  int
	calls   []string
	fails   map[string]error
	blocks  map[string]chan struct{}
}

var _ backend.Backend = (*Fake)(nil)

// New returns an empty fake.
func New() *Fake {
	return &Fake{
		objects: map[string]*object{},
		uploads: map[string]*upload{},
		fails:   map[string]error{},
		blocks:  map[string]chan struct{}{},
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
// and returns the injected failure, if any.
func (f *Fake) enter(ctx context.Context, op string) error {
	f.mu.Lock()
	f.calls = append(f.calls, op)
	blk := f.blocks[op]
	f.mu.Unlock()
	if blk != nil {
		select {
		case <-blk:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fails[op]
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
	if err := f.enter(ctx, "Head"); err != nil {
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
	if err := f.enter(ctx, "Get"); err != nil {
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
			return &backend.Error{Op: op, Kind: backend.ErrNotModified, ETag: o.etag}
		}
	} else if !c.IfModifiedSince.IsZero() && !mod.After(c.IfModifiedSince.Truncate(time.Second)) {
		return &backend.Error{Op: op, Kind: backend.ErrNotModified, ETag: o.etag}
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
	if err := f.enter(ctx, "Put"); err != nil {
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
	f.objects[k.Raw()] = obj
	return obj.info(), nil
}

// Delete removes an object; a missing key is not an error.
func (f *Fake) Delete(ctx context.Context, k key.Key) error {
	if err := f.enter(ctx, "Delete"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.objects, k.Raw())
	return nil
}

// CreateMultipart starts an upload.
func (f *Fake) CreateMultipart(ctx context.Context, k key.Key, o backend.PutOptions) (string, error) {
	if err := f.enter(ctx, "CreateMultipart"); err != nil {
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
	}
	return id, nil
}

func (f *Fake) openUpload(op, id, k string) (*upload, error) {
	u, ok := f.uploads[id]
	if !ok || u.key != k {
		return nil, fail(op, backend.ErrNotFound, "no such upload")
	}
	return u, nil
}

// UploadPart stores one part. The minimum part size is not enforced.
func (f *Fake) UploadPart(ctx context.Context, k key.Key, uploadID string, n int32, body io.ReadSeeker, size int64) (string, error) {
	if err := f.enter(ctx, "UploadPart"); err != nil {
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
	if n < 1 || n > 10000 {
		return "", fail("UploadPart", backend.ErrBackend, "part number out of range")
	}
	p := part{data: data, etag: quote(sum[:]), sum: sum}
	u.parts[n] = p
	return p.etag, nil
}

// CompleteMultipart assembles the parts, in the order given, into an object.
func (f *Fake) CompleteMultipart(ctx context.Context, k key.Key, uploadID string, parts []backend.CompletedPart) (backend.ObjectInfo, error) {
	if err := f.enter(ctx, "CompleteMultipart"); err != nil {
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
	total := md5Sum(sums)
	etag := `"` + hex.EncodeToString(total[:]) + "-" + strconv.Itoa(len(parts)) + `"`
	obj := newObject(data, etag, u.opts)
	f.objects[k.Raw()] = obj
	delete(f.uploads, uploadID)
	return obj.info(), nil
}

// AbortMultipart discards an upload.
func (f *Fake) AbortMultipart(ctx context.Context, k key.Key, uploadID string) error {
	if err := f.enter(ctx, "AbortMultipart"); err != nil {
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
	return f.enter(ctx, "CheckBucket")
}
