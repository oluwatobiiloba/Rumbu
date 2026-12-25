package transfer

import (
	"context"
	"maps"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// AccessResult is what SetAccess returns. Meta and Eff are the object's
// access state after the call. Changed is false when the object already had
// that state and no copy ran. After an error that follows the first HEAD,
// Meta holds the object's metadata as first seen, so the caller can name it.
type AccessResult struct {
	Info    backend.ObjectInfo
	Meta    backend.Meta
	Eff     access.Effective
	Changed bool
}

// SetAccess changes the visibility or class of k (ADR 0011 section 2): a
// server-side copy onto itself with REPLACE, which resends the six content
// headers and the foreign metadata beside the new rumbufs-* names. It keeps
// rumbufs-id, rumbufs-key and rumbufs-v, and stamps an id only when the object had
// none. A state that does not change makes no copy.
func (s *Service) SetAccess(ctx context.Context, be backend.Backend, pol *access.Policy, k key.Key, c access.AccessChange) (AccessResult, error) {
	var res, seen AccessResult
	err := retrying(func() (bool, error) {
		info, err := be.Head(ctx, k, backend.Conditions{})
		if err != nil {
			return false, err
		}
		existing := backend.DecodeMeta(info.Metadata)
		if seen.Meta.ID == "" { // a retry may find the object rewritten; the first sight names it.
			seen = AccessResult{Meta: existing, Eff: pol.Effective(k, existing)}
		}
		var stale bool
		res, stale, err = s.flip(ctx, be, pol, k, info, c)
		return stale, err
	})
	if err != nil {
		return seen, err
	}
	return res, nil
}

// flip applies c to the object that info describes. stale means the object is
// no longer that one: nothing about it was decided and the caller must read it
// again.
func (s *Service) flip(ctx context.Context, be backend.Backend, pol *access.Policy, k key.Key, info backend.ObjectInfo, c access.AccessChange) (res AccessResult, stale bool, err error) {
	existing := backend.DecodeMeta(info.Metadata)
	meta, eff, err := pol.DecideFlip(k, existing, c)
	if err != nil {
		return AccessResult{}, false, err
	}
	if meta == existing {
		return AccessResult{Info: info, Meta: meta, Eff: eff}, false, nil
	}
	// Only a change copies, so only a change needs the size to fit (C9).
	if info.Size > s.l.MaxSingleCopy {
		return AccessResult{}, false, ErrRequiresIndex
	}
	if meta.ID == "" {
		meta.ID = s.newID()
	}
	md := backend.Foreign(info.Metadata)
	maps.Copy(md, meta.Encode())
	if backend.MetadataSize(md) > backend.MaxMetadataBytes {
		return AccessResult{}, false, ErrMetadataTooLarge
	}
	out, stale, err := copyOnce(ctx, be, s.b.h.PostWriteUnverified, k, k, info, backend.CopyOptions{
		Headers: info.Headers(), Metadata: md, Preserve: info.Preserve,
	})
	if err != nil || stale {
		return AccessResult{}, stale, err
	}
	return AccessResult{Info: out, Meta: meta, Eff: eff, Changed: true}, false, nil
}
