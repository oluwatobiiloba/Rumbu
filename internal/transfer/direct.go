package transfer

import (
	"context"
	"errors"
	"io"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/sniff"
)

// MaxDirectPut is the largest file one presigned PUT may store. It is also the
// largest that Complete can copy to make public.
const MaxDirectPut int64 = 5 * 1024 * miB

// sniffBytes is how much of a file Complete reads to judge its type.
const sniffBytes = 512

var (
	// ErrUploadMismatch means the stored object is not the one the token
	// describes.
	ErrUploadMismatch = errors.New("upload does not match its token")
	// ErrTypeMismatch means a file's first bytes are not of its declared type.
	ErrTypeMismatch = errors.New("content does not match the declared type")
	// ErrClassRaised means Direct.ClassOK refused the object's class.
	ErrClassRaised = errors.New("class no longer fits the token")
)

// KeptPrivateError is an access rule that refused the visibility of a finished
// direct upload. The object passed every other check and stays private.
type KeptPrivateError struct{ Err error }

func (e *KeptPrivateError) Error() string { return "kept private: " + e.Err.Error() }

// Unwrap returns the access package's error.
func (e *KeptPrivateError) Unwrap() error { return e.Err }

// Direct is what the token of a direct upload says about its object.
type Direct struct {
	// ObjectID is the rumbufs-id stamped on the upload. An object at the key
	// with another ID belongs to somebody else.
	ObjectID string
	// Class is the stamped class; ClassUnset when none was stamped.
	Class backend.Class
	// Visibility is applied once the checks pass.
	Visibility backend.Visibility
	// MaxBytes is the size limit; 0 means none.
	MaxBytes int64
	// Size is the declared size, when SizeSet.
	Size    int64
	SizeSet bool
	// Types are the allowed media types. When set, the file's first bytes must
	// also agree with its stored type.
	Types []string
	// ClassOK says whether the token may still be used for an object whose
	// effective class is cls.
	ClassOK func(cls backend.Class) bool
}

// Complete checks a direct upload and applies its visibility (ADR 0011 section
// 5). A file that breaks a check is deleted, but only while it is the token's
// own (R188). The visibility change is conditional on the very object that was
// checked: when a client swaps the file in between, the new one is checked
// from the start. Complete may be repeated. With an error, the result describes
// the token's own object as it was read, if it was.
func (s *Service) Complete(ctx context.Context, be backend.Backend, pol *access.Policy, k key.Key, d Direct) (PutResult, error) {
	var out, seen PutResult
	err := retrying(func() (stale bool, err error) {
		info, err := be.Head(ctx, k, backend.Conditions{})
		if err != nil {
			return false, err
		}
		meta := backend.DecodeMeta(info.Metadata)
		if meta.ID != d.ObjectID || (len(d.Types) > 0 && !access.TypeIn(d.Types, info.ContentType)) {
			// Another writer's object, or one whose type was changed later: the
			// upload was signed with a type of the token. It is not ours to
			// judge, publish or delete.
			return false, ErrUploadMismatch
		}
		eff := pol.Effective(k, meta)
		seen = PutResult{Meta: meta, Class: eff.Class, Visibility: eff.Visibility}
		if !d.ClassOK(eff.Class) {
			return false, ErrClassRaised
		}
		err = s.checkDirect(ctx, be, k, info, meta, d)
		switch {
		case errors.Is(err, errChanged):
			return true, nil
		case breaksToken(err):
			// The store has no conditional delete, so another writer's object
			// that arrives after the last HEAD would be deleted too. The window
			// is one round trip (U14).
			if derr := be.Delete(ctx, k); derr != nil {
				return false, derr // the file is still there, private: a repeat tries again.
			}
			return false, err
		case err != nil:
			return false, err
		}
		out = PutResult{Info: info, Meta: meta, Class: eff.Class, Visibility: eff.Visibility}
		if meta.Visibility == backend.Private && d.Visibility == backend.Private {
			return false, nil
		}
		res, stale, err := s.flip(ctx, be, pol, k, info, access.AccessChange{Visibility: d.Visibility, VisibilitySet: true})
		if refusesVisibility(err) {
			return false, &KeptPrivateError{Err: err}
		}
		if err != nil || stale {
			return stale, err
		}
		out = PutResult{Info: res.Info, Meta: res.Meta, Class: res.Eff.Class, Visibility: res.Eff.Visibility}
		out.Info.Size, out.Info.ContentType = info.Size, info.ContentType // a copy does not always report them.
		return false, nil
	})
	if err != nil {
		return seen, err
	}
	return out, nil
}

// checkDirect compares the stored object with the token.
func (s *Service) checkDirect(ctx context.Context, be backend.Backend, k key.Key, info backend.ObjectInfo, meta backend.Meta, d Direct) error {
	switch {
	case d.MaxBytes > 0 && info.Size > d.MaxBytes:
		return access.ErrAboveMaxBytes
	case d.SizeSet && info.Size != d.Size:
		return ErrUploadMismatch
	case meta.Class < d.Class || meta.KeyGenerated:
		// The signature covers these names and RumbuFS only raises a class, so
		// the store let a client change them.
		return ErrUploadMismatch
	case len(d.Types) == 0:
		return nil
	}
	head, err := s.firstBytes(ctx, be, k, info)
	if err != nil {
		return err
	}
	// Reading took time, and what follows writes back or deletes what info
	// describes. A raised class changes the metadata alone, so the ETag that
	// makes the copy conditional does not show it.
	now, err := be.Head(ctx, k, backend.Conditions{})
	if err != nil {
		return err
	}
	if now.ETag != info.ETag || now.ContentType != info.ContentType || backend.DecodeMeta(now.Metadata) != meta {
		return errChanged
	}
	if !sniff.Agrees(info.ContentType, head) {
		return ErrTypeMismatch
	}
	return nil
}

// firstBytes reads the start of the object that info describes.
func (s *Service) firstBytes(ctx context.Context, be backend.Backend, k key.Key, info backend.ObjectInfo) ([]byte, error) {
	head := make([]byte, min(info.Size, sniffBytes))
	if len(head) == 0 {
		return nil, nil // an empty object has no range to ask for.
	}
	o, err := s.Open(ctx, be, k, info, backend.GetOptions{Range: ByteRange{End: int64(len(head)) - 1}.Header()})
	if err != nil {
		return nil, err
	}
	defer func() { _ = o.Body.Close() }()
	if _, err := io.ReadFull(o.Body, head); err != nil {
		return nil, &backend.Error{Op: "Get", Kind: backend.ErrUnavailable, Cause: "the first bytes could not be read"}
	}
	return head, nil
}

// breaksToken reports an upload that its token does not allow.
func breaksToken(err error) bool {
	return errors.Is(err, access.ErrAboveMaxBytes) || errors.Is(err, ErrUploadMismatch) || errors.Is(err, ErrTypeMismatch)
}

// refusesVisibility reports a visibility that the rules or the class forbid.
func refusesVisibility(err error) bool {
	return errors.Is(err, access.ErrVisibilityAboveCeiling) || errors.Is(err, access.ErrSensitiveCannotBePublic) ||
		errors.Is(err, access.ErrPublicPIINeedsOpaqueKey)
}
