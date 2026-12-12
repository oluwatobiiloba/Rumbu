// Package backend defines what Rumbu needs from an object store. Drivers
// (internal/backend/s3) and the in-memory fake (memfake) implement Backend;
// the conformance suite in backendtest holds them to the same behaviour.
package backend

import (
	"context"
	"io"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// Backend is the object-store contract. Every method takes a validated
// key.Key. Failures are *Error values whose Kind is one of the Err* sentinels
// in errors.go, so callers test them with errors.Is.
type Backend interface {
	Head(ctx context.Context, k key.Key, c Conditions) (ObjectInfo, error)
	Get(ctx context.Context, k key.Key, o GetOptions) (*Object, error)
	Put(ctx context.Context, k key.Key, body io.ReadSeeker, size int64, o PutOptions) (ObjectInfo, error)
	Delete(ctx context.Context, k key.Key) error
	CreateMultipart(ctx context.Context, k key.Key, o PutOptions) (uploadID string, err error)
	UploadPart(ctx context.Context, k key.Key, uploadID string, n int32, body io.ReadSeeker, size int64) (etag string, err error)
	CompleteMultipart(ctx context.Context, k key.Key, uploadID string, parts []CompletedPart) (ObjectInfo, error)
	AbortMultipart(ctx context.Context, k key.Key, uploadID string) error
	CheckBucket(ctx context.Context) error
}

// Conditions are the RFC 9110 preconditions. A zero value means absent.
type Conditions struct {
	IfMatch           string
	IfNoneMatch       string
	IfModifiedSince   time.Time
	IfUnmodifiedSince time.Time
}

// GetOptions are the conditions plus an optional single range ("bytes=...").
type GetOptions struct {
	Conditions
	Range string
}

// PutOptions describe a write. Metadata uses the logical (lowercase)
// rumbu-* names; drivers hide the provider encoding.
type PutOptions struct {
	ContentType string
	Metadata    map[string]string
}

// ObjectInfo describes a stored object. Size is always the size of the whole
// object, also for a ranged Get; the range length is Range.End-Range.Start+1.
type ObjectInfo struct {
	Size         int64
	ETag         string
	LastModified time.Time
	ContentType  string
	Metadata     map[string]string
}

// Object is a Get result. Range is nil when Body is the full object.
type Object struct {
	Info  ObjectInfo
	Body  io.ReadCloser
	Range *ContentRange
}

// ContentRange is an inclusive byte range and the full object size.
type ContentRange struct{ Start, End, Total int64 }

// CompletedPart names one uploaded part for CompleteMultipart.
type CompletedPart struct {
	Number int32
	ETag   string
}
