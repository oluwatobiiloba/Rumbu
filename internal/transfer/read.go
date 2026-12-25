package transfer

import (
	"context"
	"errors"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// ReadRequest is a normalised GET. RangeSet is true for a RangeOK range,
// Unsatisfiable for a RangeUnsatisfiable one.
type ReadRequest struct {
	Conditions    backend.Conditions
	Range         ByteRange
	RangeSet      bool
	Unsatisfiable bool
	IfRange       string
}

// RangeError is backend.ErrRangeNotSatisfiable for an object whose size is
// already known.
type RangeError struct{ Size int64 }

func (*RangeError) Error() string { return backend.ErrRangeNotSatisfiable.Error() }

// Unwrap makes errors.Is find backend.ErrRangeNotSatisfiable.
func (*RangeError) Unwrap() error { return backend.ErrRangeNotSatisfiable }

// Get reads an object. With a range and an If-Range validator that does not
// match the stored object, it refetches the whole object (RFC 9110 13.1.5).
func (s *Service) Get(ctx context.Context, be backend.Backend, k key.Key, rr ReadRequest) (*backend.Object, error) {
	opts := backend.GetOptions{Conditions: rr.Conditions}
	if rr.Unsatisfiable {
		// No store can be asked for this range. The preconditions and a stale
		// If-Range still come before the 416 (RFC 9110 13.2.2, 13.1.5).
		info, err := be.Head(ctx, k, rr.Conditions)
		if err != nil {
			return nil, err
		}
		if rr.IfRange == "" || IfRangeMatches(rr.IfRange, info.ETag, info.LastModified) {
			return nil, &RangeError{Size: info.Size}
		}
		return be.Get(ctx, k, opts)
	}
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
		if herr != nil || IfRangeMatches(rr.IfRange, info.ETag, info.LastModified) {
			return nil, err
		}
		opts.Range = ""
		return be.Get(ctx, k, opts)
	}
	if err != nil || !rr.RangeSet || rr.IfRange == "" || IfRangeMatches(rr.IfRange, o.Info.ETag, o.Info.LastModified) {
		return o, err
	}
	_ = o.Body.Close()
	opts.Range = ""
	return be.Get(ctx, k, opts)
}

// errChanged is the failure of Open when the object is no longer the one the
// caller described.
var errChanged = &backend.Error{Op: "Get", Kind: backend.ErrUnavailable, Cause: "the object changed during a ranged read"}

// Open reads an object that info described a moment ago, whole or in the
// absolute range opts asks for. A range was worked out from info, so it must
// still be a range of that object: anything else is ErrUnavailable. The caller
// must judge the returned metadata, which may be newer than info's.
func (s *Service) Open(ctx context.Context, be backend.Backend, k key.Key, info backend.ObjectInfo, opts backend.GetOptions) (*backend.Object, error) {
	o, err := be.Get(ctx, k, opts)
	if opts.Range == "" {
		return o, err
	}
	if errors.Is(err, backend.ErrRangeNotSatisfiable) {
		return nil, errChanged
	}
	if err != nil {
		return nil, err
	}
	if o.Info.ETag != info.ETag || o.Range == nil || o.Range.Total != info.Size || opts.Range != (ByteRange{Start: o.Range.Start, End: o.Range.End}).Header() {
		_ = o.Body.Close()
		return nil, errChanged
	}
	return o, nil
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
