package memfake

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// Query names of the fake's presigned URLs. They look like S3's so that a
// test which searches logs for a leaked signature finds the fake's too.
const (
	qDate    = "X-Amz-Date"
	qExpires = "X-Amz-Expires"
	qSigned  = "X-Amz-SignedHeaders"
	qSig     = "X-Amz-Signature"

	qPart     = "partNumber"
	qUpload   = "uploadId"
	qRespType = "response-content-type"
	qRespDisp = "response-content-disposition"
	qRespCC   = "response-cache-control"

	metaPrefix = "x-amz-meta-"
	dateLayout = "20060102T150405Z"
)

// presignSecret signs the fake's URLs. It protects nothing.
var presignSecret = []byte("memfake")

// Serve starts an HTTP server that accepts f's presigned requests, and stops
// it when the test ends. Without it the URLs point at a host that does not
// exist. It returns f.
func (f *Fake) Serve(t testing.TB) *Fake {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.base = srv.URL
	return f
}

// AcceptTampered makes the server skip the signature check, as a store that
// must not get the Presign capability would.
func (f *Fake) AcceptTampered(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.acceptTampered = on
}

// sign computes the signature over the method, the path, the query without
// the signature, and the signed headers.
func sign(method, path string, q url.Values, headers map[string][]string) string {
	m := hmac.New(sha256.New, presignSecret)
	c := make(url.Values, len(q))
	for k, v := range q {
		if k != qSig {
			c[k] = v
		}
	}
	_, _ = io.WriteString(m, method+"\n"+path+"\n"+c.Encode()+"\n")
	for _, name := range strings.Split(q.Get(qSigned), ";") {
		_, _ = io.WriteString(m, name+":"+strings.Join(headers[name], ",")+"\n")
	}
	return hex.EncodeToString(m.Sum(nil))
}

func (f *Fake) presign(ctx context.Context, op, method string, k key.Key, q url.Values, headers map[string]string, ttl time.Duration) (backend.PresignedRequest, error) {
	if err := backend.CheckPresignTTL(op, ttl); err != nil {
		return backend.PresignedRequest{}, err
	}
	leave, err := f.enter(ctx, op)
	defer leave()
	if err != nil {
		return backend.PresignedRequest{}, err
	}
	f.mu.Lock()
	base := f.base
	f.mu.Unlock()
	if base == "" {
		base = "http://memfake.invalid"
	}
	u, err := url.Parse(base)
	if err != nil {
		return backend.PresignedRequest{}, fail(op, backend.ErrBackend, "base URL")
	}
	u.Path = "/" + k.Raw()
	names := []string{"host"}
	values := map[string][]string{"host": {u.Host}}
	for n, v := range headers {
		names = append(names, n)
		values[n] = []string{v}
	}
	slices.Sort(names)
	q.Set(qDate, time.Now().UTC().Format(dateLayout))
	q.Set(qExpires, strconv.Itoa(int(ttl/time.Second)))
	q.Set(qSigned, strings.Join(names, ";"))
	q.Set(qSig, sign(method, u.Path, q, values))
	u.RawQuery = q.Encode()
	return backend.PresignedRequest{URL: u.String(), Method: method, Headers: headers}, nil
}

// PresignGet implements backend.Backend.
func (f *Fake) PresignGet(ctx context.Context, k key.Key, o backend.PresignGetOptions, ttl time.Duration) (backend.PresignedRequest, error) {
	q := url.Values{}
	for name, v := range map[string]string{qRespType: o.ContentType, qRespDisp: o.ContentDisposition, qRespCC: o.CacheControl} {
		if v != "" {
			q.Set(name, v)
		}
	}
	return f.presign(ctx, "PresignGet", http.MethodGet, k, q, map[string]string{}, ttl)
}

// PresignPut implements backend.Backend.
func (f *Fake) PresignPut(ctx context.Context, k key.Key, o backend.PutOptions, ttl time.Duration) (backend.PresignedRequest, error) {
	h := map[string]string{"content-type": o.ContentType}
	if o.ContentType == "" {
		h["content-type"] = backend.DefaultContentType
	}
	for name, v := range o.Metadata {
		h[metaPrefix+strings.ToLower(name)] = v
	}
	if o.Cond.IfMatch != "" {
		h["if-match"] = o.Cond.IfMatch
	}
	if o.Cond.IfNoneMatch {
		h["if-none-match"] = "*"
	}
	return f.presign(ctx, "PresignPut", http.MethodPut, k, url.Values{}, h, ttl)
}

// PresignPart implements backend.Backend.
func (f *Fake) PresignPart(ctx context.Context, k key.Key, uploadID string, n int32, ttl time.Duration) (backend.PresignedRequest, error) {
	if uploadID == "" || n < 1 || n > backend.MaxParts {
		return backend.PresignedRequest{}, fail("PresignPart", backend.ErrBackend, "part number or upload id out of range")
	}
	q := url.Values{qPart: {strconv.Itoa(int(n))}, qUpload: {uploadID}}
	return f.presign(ctx, "PresignPart", http.MethodPut, k, q, map[string]string{}, ttl)
}

// refuse answers like S3: a status and an XML error with a code.
func refuse(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>`+code+`</Code></Error>`)
}

// verify checks a presigned request as S3 does: the signature covers the
// signed headers as received, no other x-amz-* header may be present, and the
// lifetime has not passed. It returns an error code, or "".
func verify(r *http.Request) string {
	q := r.URL.Query()
	signed := strings.Split(q.Get(qSigned), ";")
	got := map[string][]string{"host": {r.Host}}
	for name, vs := range r.Header {
		n := strings.ToLower(name)
		got[n] = append(got[n], vs...)
	}
	if !hmac.Equal([]byte(q.Get(qSig)), []byte(sign(r.Method, r.URL.Path, q, got))) {
		return "SignatureDoesNotMatch"
	}
	for n := range got {
		if strings.HasPrefix(n, "x-amz-") && !slices.Contains(signed, n) {
			return "AccessDenied"
		}
	}
	at, err := time.Parse(dateLayout, q.Get(qDate))
	secs, err2 := strconv.Atoi(q.Get(qExpires))
	if err != nil || err2 != nil || !time.Now().Before(at.Add(time.Duration(secs)*time.Second)) {
		return "AccessDenied"
	}
	return ""
}

// ServeHTTP accepts the requests PresignGet, PresignPut and PresignPart
// describe. It does not go through the hooks: Calls, Fail and Block see only
// what RumbuFS asks of the store, never what a client sends to it.
func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	lax := f.acceptTampered
	f.mu.Unlock()
	if code := verify(r); code != "" && !lax {
		refuse(w, http.StatusForbidden, code)
		return
	}
	raw := strings.TrimPrefix(r.URL.Path, "/")
	switch r.Method {
	case http.MethodGet:
		f.serveGet(w, r, raw)
	case http.MethodPut:
		f.servePut(w, r, raw)
	default:
		refuse(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}

func (f *Fake) serveGet(w http.ResponseWriter, r *http.Request, raw string) {
	f.mu.Lock()
	o, ok := f.objects[raw]
	f.mu.Unlock()
	if !ok {
		refuse(w, http.StatusNotFound, "NoSuchKey")
		return
	}
	info := o.info() // a stored object is never changed, only replaced
	h := w.Header()
	for name, v := range map[string]string{
		"Content-Type": info.ContentType, "Content-Disposition": info.ContentDisposition, "Cache-Control": info.CacheControl,
		"Content-Encoding": info.ContentEncoding, "Content-Language": info.ContentLanguage, "Expires": info.Expires, "ETag": info.ETag,
	} {
		if v != "" {
			h.Set(name, v)
		}
	}
	for name, v := range info.Metadata {
		h.Set(metaPrefix+name, v)
	}
	q := r.URL.Query()
	for param, name := range map[string]string{qRespType: "Content-Type", qRespDisp: "Content-Disposition", qRespCC: "Cache-Control"} {
		if v := q.Get(param); v != "" {
			h.Set(name, v)
		}
	}
	http.ServeContent(w, r, "", info.LastModified, bytes.NewReader(o.data))
}

func (f *Fake) servePut(w http.ResponseWriter, r *http.Request, raw string) {
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r.Body); err != nil {
		refuse(w, http.StatusBadRequest, "IncompleteBody")
		return
	}
	sum := md5Sum(buf.Bytes())
	etag := quote(sum[:])
	q := r.URL.Query()
	f.mu.Lock()
	defer f.mu.Unlock()
	if id := q.Get(qUpload); id != "" {
		u, ok := f.uploads[id]
		n, err := strconv.ParseInt(q.Get(qPart), 10, 32)
		if !ok || u.key != raw || err != nil {
			refuse(w, http.StatusNotFound, "NoSuchUpload")
			return
		}
		u.parts[int32(n)] = part{data: buf.Bytes(), etag: etag, sum: sum}
	} else {
		cond := backend.WriteCondition{IfMatch: r.Header.Get("If-Match"), IfNoneMatch: r.Header.Get("If-None-Match") == "*"}
		if f.checkWrite("Put", raw, cond) != nil {
			refuse(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		meta := map[string]string{}
		for name, vs := range r.Header {
			if m, ok := strings.CutPrefix(strings.ToLower(name), metaPrefix); ok {
				meta[m] = strings.Join(vs, ",")
			}
		}
		f.objects[raw] = newObject(buf.Bytes(), etag, backend.PutOptions{ContentType: r.Header.Get("Content-Type"), Metadata: meta})
	}
	w.Header().Set("ETag", etag)
	w.WriteHeader(http.StatusOK)
}
