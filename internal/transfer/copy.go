package transfer

import (
	"context"
	"errors"
	"fmt"
	"maps"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

var (
	// ErrRequiresIndex means the object is larger than MaxSingleCopy, so it
	// cannot be copied or patched in one server-side call.
	ErrRequiresIndex = errors.New("object too large for a single copy")
	// ErrCopyConflict means the source changed during the copy, twice.
	ErrCopyConflict = errors.New("source changed during copy")
	// ErrMetadataTooLarge means the destination metadata would exceed the
	// store's limit.
	ErrMetadataTooLarge = errors.New("metadata too large")
	// ErrSourceNotDeleted means a move copied the object but could not
	// delete the source. Both objects exist.
	ErrSourceNotDeleted = errors.New("source not deleted after copy")
	// ErrSameKey means a move named the same key as source and destination.
	ErrSameKey = errors.New("source and destination are the same key")
)

// CopyResult is what a successful Copy or Move returns. Class and Visibility
// are the destination's effective values. Source and SourceMeta describe the
// source as it was read, for the audit of the read.
type CopyResult struct {
	Info       backend.ObjectInfo
	Meta       backend.Meta
	Class      backend.Class
	Visibility backend.Visibility
	Source     backend.ObjectInfo
	SourceMeta backend.Meta
}

// HeaderPatch changes content headers. A nil field is unchanged; a pointer
// to "" clears the header. Expires arrives already formatted as an HTTP date.
type HeaderPatch struct {
	ContentType, CacheControl, ContentDisposition, ContentEncoding, ContentLanguage, Expires *string
}

// PatchResult is what a successful PatchHeaders returns. Meta is the
// object's metadata as it was and still is.
type PatchResult struct {
	Info       backend.ObjectInfo
	Meta       backend.Meta
	Class      backend.Class
	Visibility backend.Visibility
}

// attempts is how many times a copy runs against a changing source: the
// first try and one retry.
const attempts = 2

// retrying runs try until it reports a stale source or fails; a second stale
// result is ErrCopyConflict.
func retrying(try func() (stale bool, err error)) error {
	for range attempts {
		stale, err := try()
		if err != nil {
			return err
		}
		if !stale {
			return nil
		}
	}
	return ErrCopyConflict
}

// copyOnce runs one Copy of src (read as srcInfo) to dst. It reports stale
// when the source changed: a 412 from the store, or, without ConditionalCopy,
// a different ETag when the source is read again afterwards. On
// ErrUnverified the returned info carries the store's ETag and
// LastModified (from the driver's partial info, or else from the error) with
// the size of the source, and unverified runs, as it does for a Put.
func copyOnce(ctx context.Context, be backend.Backend, unverified func(context.Context, string), src, dst key.Key, srcInfo backend.ObjectInfo, o backend.CopyOptions) (info backend.ObjectInfo, stale bool, err error) {
	conditional := be.Capabilities().ConditionalCopy
	if conditional {
		o.IfMatch = srcInfo.ETag
	}
	info, err = be.Copy(ctx, src, dst, o)
	switch {
	case errors.Is(err, backend.ErrPreconditionFailed):
		return backend.ObjectInfo{}, true, nil
	case errors.Is(err, backend.ErrUnverified):
		var ue *backend.Error
		if errors.As(err, &ue) {
			if info.ETag == "" {
				info.ETag = ue.ETag
			}
			if info.LastModified.IsZero() {
				info.LastModified = ue.LastModified
			}
		}
		info.Size = srcInfo.Size
		if unverified != nil {
			unverified(ctx, "Copy")
		}
	case err != nil:
		return backend.ObjectInfo{}, false, err
	}
	if !conditional {
		again, herr := be.Head(ctx, src, backend.Conditions{})
		if herr != nil {
			return backend.ObjectInfo{}, false, herr
		}
		if again.ETag != srcInfo.ETag {
			return backend.ObjectInfo{}, true, nil
		}
	}
	return info, false, nil
}

// Copy copies src to dst inside the store and stamps the destination (C15,
// C16): private, the highest class of the source (its stamp and the rules
// matching it), the destination's stamp and its rules, a new object id, no
// generated-key mark. The destination's max_bytes and allowed_types apply.
func (s *Service) Copy(ctx context.Context, be backend.Backend, pol *access.Policy, src, dst key.Key) (CopyResult, error) {
	return s.copyObject(ctx, be, pol, src, dst, false)
}

// Move copies src to dst, keeping the source's object id, then deletes src.
// When the delete fails it returns the result and an error wrapping
// ErrSourceNotDeleted and the backend error; both objects exist.
func (s *Service) Move(ctx context.Context, be backend.Backend, pol *access.Policy, src, dst key.Key) (CopyResult, error) {
	if src == dst {
		return CopyResult{}, ErrSameKey
	}
	res, err := s.copyObject(ctx, be, pol, src, dst, true)
	if err != nil {
		return CopyResult{}, err
	}
	if err := be.Delete(ctx, src); err != nil {
		return res, fmt.Errorf("%w: %w", ErrSourceNotDeleted, err)
	}
	return res, nil
}

func (s *Service) copyObject(ctx context.Context, be backend.Backend, pol *access.Policy, src, dst key.Key, keepID bool) (CopyResult, error) {
	var res CopyResult
	err := retrying(func() (bool, error) {
		srcInfo, err := be.Head(ctx, src, backend.Conditions{})
		if err != nil {
			return false, err
		}
		if srcInfo.Size > s.l.MaxSingleCopy {
			return false, ErrRequiresIndex
		}
		// The destination's own limits apply to what is copied (C6).
		if err := pol.CheckContent(dst, srcInfo.Size, srcInfo.ContentType); err != nil {
			return false, err
		}
		var existing *backend.Meta
		switch dstInfo, err := be.Head(ctx, dst, backend.Conditions{}); {
		case err == nil:
			m := backend.DecodeMeta(dstInfo.Metadata)
			existing = &m
		case errors.Is(err, backend.ErrNotFound):
		default:
			return false, err
		}

		srcMeta := backend.DecodeMeta(srcInfo.Metadata)
		meta, eff := pol.DecideCopy(src, srcMeta, dst, existing)
		if keepID && srcMeta.ID != "" {
			meta.ID = srcMeta.ID
		} else {
			meta.ID = s.newID()
		}
		md := backend.Foreign(srcInfo.Metadata)
		maps.Copy(md, meta.Encode())
		if backend.MetadataSize(md) > backend.MaxMetadataBytes {
			return false, ErrMetadataTooLarge
		}

		info, stale, err := copyOnce(ctx, be, s.b.h.PostWriteUnverified, src, dst, srcInfo, backend.CopyOptions{
			Headers: srcInfo.Headers(), Metadata: md, Preserve: srcInfo.Preserve,
		})
		if err != nil || stale {
			return stale, err
		}
		res = CopyResult{Info: info, Meta: meta, Class: eff.Class, Visibility: eff.Visibility, Source: srcInfo, SourceMeta: srcMeta}
		return false, nil
	})
	if err != nil {
		return CopyResult{}, err
	}
	return res, nil
}

// PatchHeaders changes the content headers of k with a server-side copy onto
// itself. The metadata goes back exactly as stored; no object id is stamped.
// An error after the HEAD succeeded comes with a result that holds the
// object's Meta, so the caller can name it; before that, and when the HEAD
// fails, the result is zero.
func (s *Service) PatchHeaders(ctx context.Context, be backend.Backend, pol *access.Policy, k key.Key, p HeaderPatch) (PatchResult, error) {
	var res, seen PatchResult
	err := retrying(func() (bool, error) {
		info, err := be.Head(ctx, k, backend.Conditions{})
		if err != nil {
			return false, err
		}
		if seen.Meta.ID == "" { // a retry may find the object rewritten; the first sight names it.
			seen = PatchResult{Meta: backend.DecodeMeta(info.Metadata)}
		}
		if info.Size > s.l.MaxSingleCopy {
			return false, ErrRequiresIndex
		}
		h := info.Headers()
		for _, f := range []struct {
			patch *string
			field *string
		}{
			{p.ContentType, &h.ContentType}, {p.CacheControl, &h.CacheControl},
			{p.ContentDisposition, &h.ContentDisposition}, {p.ContentEncoding, &h.ContentEncoding},
			{p.ContentLanguage, &h.ContentLanguage}, {p.Expires, &h.Expires},
		} {
			if f.patch != nil {
				*f.field = *f.patch
			}
		}
		out, stale, err := copyOnce(ctx, be, s.b.h.PostWriteUnverified, k, k, info, backend.CopyOptions{
			Headers: h, Metadata: maps.Clone(info.Metadata), Preserve: info.Preserve,
		})
		if err != nil || stale {
			return stale, err
		}
		meta := backend.DecodeMeta(info.Metadata)
		eff := pol.Effective(k, meta)
		res = PatchResult{Info: out, Meta: meta, Class: eff.Class, Visibility: eff.Visibility}
		return false, nil
	})
	if err != nil {
		return seen, err
	}
	return res, nil
}
