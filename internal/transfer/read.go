package transfer

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// ReadRequest is a normalised GET. RangeSet is true only for a RangeOK range;
// the caller answers a RangeUnsatisfiable one itself.
type ReadRequest struct {
	Conditions backend.Conditions
	Range      ByteRange
	RangeSet   bool
	IfRange    string
}

// Get reads an object. With a range and an If-Range validator that does not
// match the stored object, it refetches the whole object (RFC 9110 13.1.5).
func (s *Service) Get(ctx context.Context, be backend.Backend, k key.Key, rr ReadRequest) (*backend.Object, error) {
	opts := backend.GetOptions{Conditions: rr.Conditions}
	if rr.RangeSet {
		opts.Range = rr.Range.Header()
	}
	o, err := be.Get(ctx, k, opts)
	if errors.Is(err, backend.ErrRangeNotSatisfiable) && rr.RangeSet && rr.IfRange != "" {
		// A stale validator means the range was never asked of this object:
		// serve it whole (C31). A matching one keeps the 416.
		info, herr := be.Head(ctx, k, backend.Conditions{})
		if errors.Is(herr, backend.ErrNotFound) {
			return nil, herr // deleted since: a missing object is a 404, not a 416.
		}
		if herr != nil || ifRangeMatches(rr.IfRange, info) {
			return nil, err
		}
		opts.Range = ""
		return be.Get(ctx, k, opts)
	}
	if err != nil || !rr.RangeSet || rr.IfRange == "" || ifRangeMatches(rr.IfRange, o.Info) {
		return o, err
	}
	_ = o.Body.Close()
	opts.Range = ""
	return be.Get(ctx, k, opts)
}

// ifRangeMatches applies the strong comparison RFC 9110 requires: a weak
// entity tag never matches, a date matches only on exact equality.
func ifRangeMatches(v string, info backend.ObjectInfo) bool {
	switch {
	case strings.HasPrefix(v, `"`):
		return v == info.ETag
	case strings.HasPrefix(v, "W/"):
		return false
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return false
	}
	return t.UTC().Equal(info.LastModified.UTC().Truncate(time.Second))
}

// Head passes a HEAD through to the backend.
func (s *Service) Head(ctx context.Context, be backend.Backend, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	return be.Head(ctx, k, c)
}

// Delete removes an object and returns what existed, for audit. A missing
// object is still deleted (idempotent) and gives nil info; any other HEAD
// failure aborts before the delete.
func (s *Service) Delete(ctx context.Context, be backend.Backend, k key.Key) (*backend.ObjectInfo, error) {
	var existing *backend.ObjectInfo
	info, err := be.Head(ctx, k, backend.Conditions{})
	switch {
	case err == nil:
		existing = &info
	case !errors.Is(err, backend.ErrNotFound):
		return nil, err
	}
	if err := be.Delete(ctx, k); err != nil {
		return existing, err
	}
	return existing, nil
}

// Size returns the object's size from a HEAD, for the Content-Range of a 416.
func (s *Service) Size(ctx context.Context, be backend.Backend, k key.Key) (int64, error) {
	info, err := be.Head(ctx, k, backend.Conditions{})
	if err != nil {
		return 0, err
	}
	return info.Size, nil
}
