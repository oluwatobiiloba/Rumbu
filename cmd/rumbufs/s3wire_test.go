package main

import (
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// s3wire speaks enough of the S3 protocol, over a memfake, for the real driver
// to run against it. It checks no signature.
type s3wire struct {
	t *testing.T
	f *memfake.Fake
	*httptest.Server

	mu    sync.Mutex
	hosts map[string]int
	ops   map[string]int
	auth  []string
}

const wireBucket = "bkt"

func newS3Wire(t *testing.T) *s3wire {
	t.Helper()
	s := &s3wire{t: t, f: memfake.New(), hosts: map[string]int{}, ops: map[string]int{}}
	s.Server = httptest.NewServer(s)
	t.Cleanup(s.Close)
	return s
}

type wireObject struct {
	Key, ETag, LastModified string
	Size                    int64
}

type wirePrefix struct{ Prefix string }

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func (s *s3wire) xml(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/xml")
	if err := xml.NewEncoder(w).Encode(v); err != nil {
		s.t.Errorf("s3wire: %v", err)
	}
}

// refuse answers err as S3 does.
func (s *s3wire) refuse(w http.ResponseWriter, err error) {
	status, code := http.StatusInternalServerError, "InternalError"
	for kind, a := range map[error]struct {
		status int
		code   string
	}{
		backend.ErrNotFound: {404, "NoSuchKey"}, backend.ErrNoSuchUpload: {404, "NoSuchUpload"}, backend.ErrPreconditionFailed: {412, "PreconditionFailed"},
		backend.ErrNotModified: {304, ""}, backend.ErrRangeNotSatisfiable: {416, "InvalidRange"}, backend.ErrInvalidToken: {400, "InvalidArgument"},
	} {
		if errors.Is(err, kind) {
			status, code = a.status, a.code
		}
	}
	w.WriteHeader(status)
	if code != "" {
		_, _ = io.WriteString(w, "<Error><Code>"+code+"</Code><Message>refused</Message></Error>")
	}
}

func wireMeta(h http.Header) map[string]string {
	meta := map[string]string{}
	for name, v := range h {
		if m, ok := strings.CutPrefix(strings.ToLower(name), "x-amz-meta-"); ok {
			meta[m] = strings.Join(v, ",")
		}
	}
	return meta
}

func (s *s3wire) headers(w http.ResponseWriter, i backend.ObjectInfo) {
	h := w.Header()
	for name, v := range map[string]string{
		"ETag": i.ETag, "Last-Modified": i.LastModified.UTC().Format(http.TimeFormat), "Content-Type": i.ContentType, "Cache-Control": i.CacheControl,
		"Content-Disposition": i.ContentDisposition, "Content-Encoding": i.ContentEncoding, "Content-Language": i.ContentLanguage, "Expires": i.Expires,
	} {
		if v != "" {
			h.Set(name, v)
		}
	}
	for name, v := range i.Metadata {
		h.Set("x-amz-meta-"+name, v)
	}
}

func (s *s3wire) seen(r *http.Request, op string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts[r.Host]++
	s.ops[op]++
	s.auth = append(s.auth, r.Header.Get("Authorization")+r.URL.RawQuery)
}

func (s *s3wire) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	bucket, raw, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if bucket != wireBucket {
		s.t.Errorf("s3wire: %s %s names another bucket", r.Method, r.URL.Path)
	}
	if strings.Contains(r.Header.Get("Content-Encoding"), "aws-chunked") {
		s.t.Error("s3wire: a chunked signature is not supported")
	}
	q := r.URL.Query()
	if raw == "" {
		s.bucket(w, r, q)
		return
	}
	k, err := key.Parse(raw)
	if err != nil {
		s.t.Errorf("s3wire: %v", err)
		return
	}
	if q.Has("uploads") || q.Has("uploadId") {
		s.multipart(w, r, k, q)
		return
	}
	s.object(w, r, k)
}

func (s *s3wire) bucket(w http.ResponseWriter, r *http.Request, q url.Values) {
	ctx := r.Context()
	n, _ := strconv.ParseInt(q.Get("max-keys"), 10, 32)
	switch {
	case r.Method == http.MethodHead:
		s.seen(r, "HeadBucket")
	case q.Has("uploads"):
		s.seen(r, "ListMultipartUploads")
		if _, err := s.f.ListMultipartUploads(ctx, backend.ListUploadsOptions{}); err != nil {
			s.refuse(w, err)
			return
		}
		s.xml(w, struct {
			XMLName xml.Name `xml:"ListMultipartUploadsResult"`
		}{})
	default:
		s.seen(r, "ListObjectsV2")
		p, err := key.ParsePrefix(q.Get("prefix"))
		if err != nil {
			s.t.Errorf("s3wire: %v", err)
			return
		}
		page, err := s.f.List(ctx, backend.ListOptions{Prefix: p, Delimiter: q.Get("delimiter"), Token: q.Get("continuation-token"), MaxKeys: int32(n)})
		if err != nil {
			s.refuse(w, err)
			return
		}
		if q.Get("encoding-type") != "url" {
			s.t.Error("s3wire: a listing without encoding-type=url")
		}
		out := struct {
			XMLName               xml.Name `xml:"ListBucketResult"`
			EncodingType          string
			IsTruncated           bool
			NextContinuationToken string `xml:",omitempty"`
			Contents              []wireObject
			CommonPrefixes        []wirePrefix
		}{EncodingType: "url", IsTruncated: page.Truncated, NextContinuationToken: page.NextToken}
		for _, o := range page.Objects {
			out.Contents = append(out.Contents, wireObject{url.QueryEscape(o.Key), o.ETag, stamp(o.LastModified), o.Size})
		}
		for _, f := range page.Prefixes {
			out.CommonPrefixes = append(out.CommonPrefixes, wirePrefix{url.QueryEscape(f)})
		}
		s.xml(w, out)
	}
}

func wireConditions(h http.Header) backend.Conditions {
	return backend.Conditions{IfMatch: h.Get("If-Match"), IfNoneMatch: h.Get("If-None-Match")}
}

func wireWrite(h http.Header) backend.WriteCondition {
	return backend.WriteCondition{IfMatch: h.Get("If-Match"), IfNoneMatch: h.Get("If-None-Match") == "*"}
}

func (s *s3wire) object(w http.ResponseWriter, r *http.Request, k key.Key) {
	ctx, h := r.Context(), r.Header
	put := backend.PutOptions{ContentType: h.Get("Content-Type"), Metadata: wireMeta(h), Cond: wireWrite(h)}
	switch src := h.Get("X-Amz-Copy-Source"); {
	case r.Method == http.MethodHead:
		s.seen(r, "HeadObject")
		i, err := s.f.Head(ctx, k, wireConditions(h))
		if err != nil {
			s.refuse(w, err)
			return
		}
		s.headers(w, i)
		w.Header().Set("Content-Length", strconv.FormatInt(i.Size, 10))
	case r.Method == http.MethodGet:
		s.seen(r, "GetObject")
		o, err := s.f.Get(ctx, k, backend.GetOptions{Conditions: wireConditions(h), Range: h.Get("Range")})
		if err != nil {
			s.refuse(w, err)
			return
		}
		defer func() { _ = o.Body.Close() }()
		s.headers(w, o.Info)
		if c := o.Range; c != nil {
			w.Header().Set("Content-Range", "bytes "+strconv.FormatInt(c.Start, 10)+"-"+strconv.FormatInt(c.End, 10)+"/"+strconv.FormatInt(c.Total, 10))
			w.WriteHeader(http.StatusPartialContent)
		}
		_, _ = io.Copy(w, o.Body)
	case r.Method == http.MethodDelete:
		s.seen(r, "DeleteObject")
		if err := s.f.Delete(ctx, k); err != nil {
			s.refuse(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case src != "":
		s.seen(r, "CopyObject")
		raw, err := url.PathUnescape(src)
		if err != nil {
			s.t.Errorf("s3wire: copy source %q", src)
			return
		}
		from, err := key.Parse(strings.TrimPrefix(raw, wireBucket+"/"))
		if err != nil {
			s.t.Errorf("s3wire: copy source %q", src)
			return
		}
		i, err := s.f.Copy(ctx, from, k, backend.CopyOptions{
			IfMatch: h.Get("X-Amz-Copy-Source-If-Match"), Metadata: put.Metadata,
			Headers: backend.ContentHeaders{
				ContentType: put.ContentType, CacheControl: h.Get("Cache-Control"), ContentDisposition: h.Get("Content-Disposition"),
				ContentEncoding: h.Get("Content-Encoding"), ContentLanguage: h.Get("Content-Language"), Expires: h.Get("Expires"),
			},
		})
		if err != nil {
			s.refuse(w, err)
			return
		}
		s.xml(w, struct {
			XMLName            xml.Name `xml:"CopyObjectResult"`
			ETag, LastModified string
		}{ETag: i.ETag, LastModified: stamp(i.LastModified)})
	case r.Method == http.MethodPut:
		s.seen(r, "PutObject")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			s.t.Errorf("s3wire: %v", err)
		}
		i, err := s.f.Put(ctx, k, strings.NewReader(string(body)), int64(len(body)), put)
		if err != nil {
			s.refuse(w, err)
			return
		}
		w.Header().Set("ETag", i.ETag)
	default:
		s.t.Errorf("s3wire: %s %s", r.Method, r.URL.Path)
	}
}

func (s *s3wire) multipart(w http.ResponseWriter, r *http.Request, k key.Key, q url.Values) {
	ctx, h, id := r.Context(), r.Header, q.Get("uploadId")
	switch {
	case q.Has("uploads"):
		s.seen(r, "CreateMultipartUpload")
		id, err := s.f.CreateMultipart(ctx, k, backend.PutOptions{ContentType: h.Get("Content-Type"), Metadata: wireMeta(h)})
		if err != nil {
			s.refuse(w, err)
			return
		}
		s.xml(w, struct {
			XMLName               xml.Name `xml:"InitiateMultipartUploadResult"`
			Bucket, Key, UploadId string   //nolint:revive // S3's own name.
		}{Bucket: wireBucket, Key: k.Raw(), UploadId: id})
	case r.Method == http.MethodPut:
		s.seen(r, "UploadPart")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			s.t.Errorf("s3wire: %v", err)
		}
		n, _ := strconv.ParseInt(q.Get("partNumber"), 10, 32)
		etag, err := s.f.UploadPart(ctx, k, id, int32(n), strings.NewReader(string(body)), int64(len(body)))
		if err != nil {
			s.refuse(w, err)
			return
		}
		w.Header().Set("ETag", etag)
	case r.Method == http.MethodGet:
		s.seen(r, "ListParts")
		page, err := s.f.ListParts(ctx, k, id, backend.ListPartsOptions{})
		if err != nil {
			s.refuse(w, err)
			return
		}
		type part struct {
			PartNumber int32
			ETag       string
			Size       int64
		}
		out := struct {
			XMLName     xml.Name `xml:"ListPartsResult"`
			IsTruncated bool
			Part        []part
		}{}
		for _, p := range page.Parts {
			out.Part = append(out.Part, part{p.Number, p.ETag, p.Size})
		}
		s.xml(w, out)
	case r.Method == http.MethodDelete:
		s.seen(r, "AbortMultipartUpload")
		if err := s.f.AbortMultipart(ctx, k, id); err != nil {
			s.refuse(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost:
		s.seen(r, "CompleteMultipartUpload")
		var in struct {
			Part []struct {
				PartNumber int32
				ETag       string
			}
		}
		if err := xml.NewDecoder(r.Body).Decode(&in); err != nil {
			s.t.Errorf("s3wire: %v", err)
			return
		}
		var parts []backend.CompletedPart
		for _, p := range in.Part {
			parts = append(parts, backend.CompletedPart{Number: p.PartNumber, ETag: p.ETag})
		}
		i, err := s.f.CompleteMultipart(ctx, k, id, parts, wireWrite(h))
		if err != nil {
			s.refuse(w, err)
			return
		}
		s.xml(w, struct {
			XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
			ETag    string
		}{ETag: i.ETag})
	default:
		s.t.Errorf("s3wire: %s %s", r.Method, r.URL)
	}
}
