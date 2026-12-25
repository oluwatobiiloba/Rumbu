package transfer

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

const (
	// MaxDirectMultipart is the largest file a presigned multipart upload may
	// store.
	MaxDirectMultipart int64 = 5 * 1024 * 1024 * miB
	// minDirectPart is the smallest part size DirectParts gives out.
	minDirectPart int64 = 8 * miB
)

// ErrPartList means a client's part list does not name every part of its
// upload once, or names one that the store does not hold with that ETag.
var ErrPartList = errors.New("part list does not match the upload")

// DirectParts returns how a presigned multipart upload of size bytes is cut:
// the size of every part but the last, and how many there are. It is the
// smallest whole number of MiB, at least 8, that fits the file in 10,000
// parts. A token does not carry the part size, so a version that answers
// something else for the same size breaks the uploads in progress.
func DirectParts(size int64) (partSize int64, count int32) {
	up := func(a, b int64) int64 { return (a + b - 1) / b }
	partSize = max(minDirectPart, up(up(size, backend.MaxParts), miB)*miB)
	return partSize, int32(up(size, partSize)) //nolint:gosec // at most MaxParts for a size up to MaxDirectMultipart.
}

// CompleteMultipart finishes a presigned multipart upload and then does what
// Complete does. The parts are checked before the store joins them, so a wrong
// upload is aborted and never becomes an object. A wrong list leaves the
// upload open: the client can send the right one. It may be repeated, also
// when the answer of an earlier call was lost: the object then tells.
func (s *Service) CompleteMultipart(ctx context.Context, be backend.Backend, pol *access.Policy, k key.Key, uploadID string, list []backend.CompletedPart, d Direct) (PutResult, error) {
	list = slices.SortedFunc(slices.Values(list), func(a, b backend.CompletedPart) int { return int(a.Number) - int(b.Number) })
	if _, n := DirectParts(d.Size); len(list) != int(n) {
		return PutResult{}, ErrPartList
	}
	for i, p := range list {
		if int(p.Number) != i+1 {
			return PutResult{}, ErrPartList
		}
	}

	// A store without conditional writes would replace whatever is at the key.
	info, err := be.Head(ctx, k, backend.Conditions{})
	switch {
	case err == nil && backend.DecodeMeta(info.Metadata).ID != d.ObjectID:
		return PutResult{}, s.giveUp(ctx, be, k, uploadID, ErrUploadMismatch)
	case err == nil:
		return s.Complete(ctx, be, pol, k, d) // an earlier call joined the parts.
	case !errors.Is(err, backend.ErrNotFound):
		return PutResult{}, err
	}

	joined := s.join(ctx, be, k, uploadID, list, d)
	lost := errors.Is(joined, backend.ErrPreconditionFailed)
	switch {
	case joined == nil, lost, errors.Is(joined, backend.ErrNoSuchUpload), errors.Is(joined, backend.ErrUnverified):
		// Joined, or perhaps joined: by this call, whose first answer the
		// driver missed, or by one running at the same time.
	case breaksToken(joined):
		return PutResult{}, s.giveUp(ctx, be, k, uploadID, joined)
	default:
		return PutResult{}, joined
	}
	res, err := s.Complete(ctx, be, pol, k, d)
	switch {
	case lost && errors.Is(err, backend.ErrNotFound):
		return PutResult{}, ErrWriteConflict // the other object is gone again and the upload is still open.
	case lost && errors.Is(err, ErrUploadMismatch):
		return PutResult{}, s.giveUp(ctx, be, k, uploadID, err)
	}
	return res, err
}

// join checks the stored parts against the client's list and the declared
// size, and makes the store put them together.
func (s *Service) join(ctx context.Context, be backend.Backend, k key.Key, uploadID string, list []backend.CompletedPart, d Direct) error {
	all, err := backend.AllParts(ctx, be, k, uploadID)
	if err != nil {
		return err
	}
	stored := make(map[int32]backend.Part, len(all))
	for _, p := range all {
		stored[p.Number] = p
	}
	partSize, _ := DirectParts(d.Size)
	parts := make([]backend.CompletedPart, len(list))
	var total int64
	planned := true
	for i, want := range list {
		p, ok := stored[want.Number]
		if !ok || strings.Trim(p.ETag, `"`) != strings.Trim(want.ETag, `"`) {
			return ErrPartList
		}
		parts[i] = backend.CompletedPart{Number: p.Number, ETag: p.ETag}
		planned = planned && p.Size == min(partSize, d.Size-int64(i)*partSize)
		total += p.Size
	}
	switch {
	case d.MaxBytes > 0 && total > d.MaxBytes:
		return access.ErrAboveMaxBytes
	case !planned:
		// Stores differ on parts of other sizes, so the plan is the rule.
		return ErrUploadMismatch
	}
	_, err = be.CompleteMultipart(ctx, k, uploadID, parts, backend.WriteCondition{IfNoneMatch: be.Capabilities().ConditionalPut})
	return err
}

// giveUp aborts an upload that can never finish and returns why. When the
// abort fails it returns that error: the parts are still there, and a repeat
// tries again.
func (s *Service) giveUp(ctx context.Context, be backend.Backend, k key.Key, uploadID string, why error) error {
	if err := be.AbortMultipart(ctx, k, uploadID); err != nil && !errors.Is(err, backend.ErrNoSuchUpload) {
		return err
	}
	return why
}

// DropUpload aborts an upload whose token never reached a client. It does not
// depend on the request, which may be over. A failure is reported to the
// hooks; the sweeper finds the upload later.
func (s *Service) DropUpload(be backend.Backend, k key.Key, uploadID string) {
	ctx, cancel := context.WithTimeout(context.Background(), s.l.AbortTimeout)
	defer cancel()
	if err := be.AbortMultipart(ctx, k, uploadID); err != nil && s.b.h.AbortFailed != nil {
		s.b.h.AbortFailed(err)
	}
}
