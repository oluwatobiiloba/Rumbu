package transfer

import "errors"

// ErrTooLarge means the upload needs more parts than the limit allows.
var ErrTooLarge = errors.New("upload too large")

const (
	miB         = 1 << 20
	minPartSize = 8 * miB
	maxPartSize = 16 * miB
	peekSize    = 64 << 10
)

// PartSizeFor returns the multipart part size for an upload of size bytes
// (ADR 0013). A negative size means unknown length and gets 8 MiB. A known
// size gets ceil(size/maxParts) rounded up to a whole MiB, clamped to 8-16 MiB;
// a size that would need more than maxParts parts of 16 MiB is ErrTooLarge.
func PartSizeFor(size int64, maxParts int) (int64, error) {
	if size < 0 || maxParts < 1 {
		return minPartSize, nil
	}
	mp := int64(maxParts)
	if size > mp*maxPartSize {
		return 0, ErrTooLarge
	}
	per := (size + mp - 1) / mp
	per = (per + miB - 1) / miB * miB
	return min(max(per, minPartSize), maxPartSize), nil
}
