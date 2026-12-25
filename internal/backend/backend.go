// Package backend defines what RumbuFS needs from an object store. Drivers
// (internal/backend/s3) and the in-memory fake (memfake) implement Backend;
// the conformance suite in backendtest holds them to the same behaviour.
package backend

import (
	"context"
	"io"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/key"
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
	CompleteMultipart(ctx context.Context, k key.Key, uploadID string, parts []CompletedPart, cond WriteCondition) (ObjectInfo, error)
	AbortMultipart(ctx context.Context, k key.Key, uploadID string) error
	CheckBucket(ctx context.Context) error
	// Capabilities reports the optional operations this store supports.
	Capabilities() Capabilities
	// List returns one page of keys under o.Prefix.
	List(ctx context.Context, o ListOptions) (ListPage, error)
	// Copy copies src to dst inside the store. It always replaces the
	// content headers and the metadata with the ones in o (S3 REPLACE).
	Copy(ctx context.Context, src, dst key.Key, o CopyOptions) (ObjectInfo, error)

	// ListParts returns one page of the parts of an open multipart upload, by
	// ascending part number. AllParts walks every page.
	ListParts(ctx context.Context, k key.Key, uploadID string, o ListPartsOptions) (PartPage, error)
	// ListMultipartUploads returns one page of the open multipart uploads of
	// the whole bucket, whoever started them.
	ListMultipartUploads(ctx context.Context, o ListUploadsOptions) (UploadPage, error)

	// PresignGet, PresignPut and PresignPart return a request that a client
	// without credentials can send to the store until ttl has passed. They
	// make no call to the store, need Capabilities.Presign, and take a ttl of
	// whole seconds from MinPresignTTL to MaxPresignTTL. The URL is a secret:
	// whoever holds it can use it.
	PresignGet(ctx context.Context, k key.Key, o PresignGetOptions, ttl time.Duration) (PresignedRequest, error)
	// PresignPut signs the content type, the metadata and the condition of o,
	// so the store refuses a request that changes, drops or adds one. An empty
	// ContentType is signed as DefaultContentType. The body size is not
	// signed: the client chooses it (ADR 0011 section 5).
	PresignPut(ctx context.Context, k key.Key, o PutOptions, ttl time.Duration) (PresignedRequest, error)
	PresignPart(ctx context.Context, k key.Key, uploadID string, n int32, ttl time.Duration) (PresignedRequest, error)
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
// rumbufs-* names; drivers hide the provider encoding.
type PutOptions struct {
	ContentType string
	Metadata    map[string]string
	// Cond makes the write conditional (R159). The zero value is
	// unconditional. A multipart upload carries it on CompleteMultipart,
	// not here.
	Cond WriteCondition
}

// WriteCondition is a precondition on a content write. IfMatch is an ETag the
// stored object must have; IfNoneMatch means "*": the key must not exist. A
// store that does not honour conditions ignores it (Capabilities.ConditionalPut).
type WriteCondition struct {
	IfMatch     string
	IfNoneMatch bool
}

// IsZero reports an unconditional write.
func (c WriteCondition) IsZero() bool { return c == WriteCondition{} }

// ObjectInfo describes a stored object. Size is always the size of the whole
// object, also for a ranged Get; the range length is Range.End-Range.Start+1.
type ObjectInfo struct {
	Size         int64
	ETag         string
	LastModified time.Time
	ContentType  string
	Metadata     map[string]string

	// The raw content headers, as the store holds them.
	CacheControl       string
	ContentDisposition string
	ContentEncoding    string
	ContentLanguage    string
	Expires            string
	// Preserve holds opaque driver attributes. Pass it back unchanged in
	// CopyOptions so a Copy keeps what the driver cannot express otherwise.
	Preserve map[string]string
}

// ContentHeaders are the six content headers a store keeps with an object.
type ContentHeaders struct {
	ContentType, CacheControl, ContentDisposition, ContentEncoding, ContentLanguage, Expires string
}

// Headers returns the six content headers of the object.
func (i ObjectInfo) Headers() ContentHeaders {
	return ContentHeaders{
		ContentType:        i.ContentType,
		CacheControl:       i.CacheControl,
		ContentDisposition: i.ContentDisposition,
		ContentEncoding:    i.ContentEncoding,
		ContentLanguage:    i.ContentLanguage,
		Expires:            i.Expires,
	}
}

// CopyOptions describe a Copy. Headers, Metadata and Preserve replace those
// of the source. IfMatch, when set, is a precondition on the source ETag.
type CopyOptions struct {
	IfMatch  string
	Headers  ContentHeaders
	Metadata map[string]string
	Preserve map[string]string
}

// ListOptions describe one List call. Token is a NextToken from a previous
// page of the same Prefix and Delimiter. MaxKeys counts objects and folders
// together; zero means the store default.
type ListOptions struct {
	Prefix    key.Prefix
	Delimiter string
	Token     string
	MaxKeys   int32
}

// ListPage is one page of a listing, in byte order of the names.
type ListPage struct {
	Objects   []ListObject
	Prefixes  []string // folders, raw, each ending in the delimiter
	NextToken string   // set when Truncated
	Truncated bool
}

// ListObject is one listed object. Key is the raw provider text and need not
// be a valid key.Key.
type ListObject struct {
	Key          string
	Size         int64
	ETag         string
	LastModified time.Time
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
