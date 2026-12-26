package backend

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// DefaultContentType is what a presigned PUT signs when the caller names no
// type. Leaving the header unsigned would let the client pick any type.
const DefaultContentType = "application/octet-stream"

// The lifetimes a presigned request may have. The upper bound is SigV4's.
const (
	MinPresignTTL = time.Second
	MaxPresignTTL = 7 * 24 * time.Hour
)

// MaxParts is the largest part number of a multipart upload.
const MaxParts = 10000

// CheckPresignTTL refuses a lifetime a store would round, replace by its own
// default or reject. Drivers call it before they sign.
func CheckPresignTTL(op string, ttl time.Duration) error {
	if ttl < MinPresignTTL || ttl > MaxPresignTTL || ttl%time.Second != 0 {
		return &Error{Op: op, Kind: ErrBackend, Cause: "lifetime out of range"}
	}
	return nil
}

// PresignGetOptions replace response headers of the object. The values are
// signed, so the client cannot change them. An empty value keeps the header
// the store holds.
type PresignGetOptions struct {
	ContentType, ContentDisposition, CacheControl string
}

// PresignedRequest is a request the client must send exactly as given.
// Headers has lowercase names and leaves out Host, which every client sets
// itself. The URL is a bearer secret, so no formatting verb prints it.
type PresignedRequest struct {
	URL, Method string
	Headers     map[string]string
}

// String hides the URL and the headers.
func (r PresignedRequest) String() string { return "backend.PresignedRequest{[redacted]}" }

// GoString is the %#v form; it redacts like String.
func (r PresignedRequest) GoString() string { return r.String() }

// Format makes every verb print the redacted form.
func (r PresignedRequest) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, r.String()) }

// LogValue redacts the request for slog.
func (r PresignedRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }

// ListPartsOptions describe one ListParts call. After is the last part number
// already seen. Max is the page size; zero means the store default.
type ListPartsOptions struct {
	After int32
	Max   int32
}

// Part is one stored part of an open multipart upload.
type Part struct {
	Number int32
	ETag   string
	Size   int64
}

// PartPage is one page of parts, by ascending number. When Truncated, the
// number of the last part is the After of the next page.
type PartPage struct {
	Parts     []Part
	Truncated bool
}

// AllParts returns every part of an upload. A store whose pages do not
// advance is ErrBackend, never an endless loop.
func AllParts(ctx context.Context, b Backend, k key.Key, uploadID string) ([]Part, error) {
	var out []Part
	var after int32
	for {
		page, err := b.ListParts(ctx, k, uploadID, ListPartsOptions{After: after})
		if err != nil {
			return nil, err
		}
		for _, p := range page.Parts {
			if p.Number <= after || p.Number > MaxParts {
				return nil, &Error{Op: "ListParts", Kind: ErrBackend, Cause: "parts out of order"}
			}
			after = p.Number
			out = append(out, p)
		}
		if !page.Truncated {
			return out, nil
		}
		if len(page.Parts) == 0 {
			return nil, &Error{Op: "ListParts", Kind: ErrBackend, Cause: "empty page before the end"}
		}
	}
}

// ListUploadsOptions describe one ListMultipartUploads call. Token is a
// NextToken from the page before. Max is the page size; zero means the store
// default.
type ListUploadsOptions struct {
	Token string
	Max   int32
}

// Upload is one open multipart upload. Key is the raw provider text and need
// not be a valid key.Key. ID works with AbortMultipart, but it does not identify
// the upload: R2 returns another one in every listing, and never the one that
// CreateMultipart returned.
type Upload struct {
	Key       string
	ID        string
	Initiated time.Time
}

// UploadPage is one page of open uploads. NextToken holds a key, so it is
// never logged.
type UploadPage struct {
	Uploads   []Upload
	NextToken string // set when Truncated
	Truncated bool
}
