package backend

import (
	"errors"
	"time"
)

// Error kinds. Test with errors.Is(err, backend.ErrNotFound) and so on.
var (
	ErrNotFound            = errors.New("not found")
	ErrNotModified         = errors.New("not modified")
	ErrPreconditionFailed  = errors.New("precondition failed")
	ErrRangeNotSatisfiable = errors.New("range not satisfiable")
	ErrUnavailable         = errors.New("backend unavailable")
	// ErrThrottled: the store asked us to slow down.
	ErrThrottled = errors.New("throttled")
	// ErrInvalidToken: a List continuation token the store rejects.
	ErrInvalidToken = errors.New("invalid continuation token")
	// ErrNoSuchUpload: the multipart upload was completed, aborted or never
	// existed. It is not ErrNotFound, which is about objects.
	ErrNoSuchUpload = errors.New("no such upload")
	// ErrUnverified: the write was accepted but its result could not be
	// confirmed. ETag and LastModified, when known, are set on the Error.
	ErrUnverified = errors.New("result unverified")
	// ErrBackend is any other backend failure; it maps to a 500.
	ErrBackend = errors.New("backend error")
)

// Error is what every Backend method returns on failure.
type Error struct {
	Op   string // the method name, for example "Get"
	Kind error  // one of the Err* sentinels
	// ETag is set for ErrNotModified and ErrUnverified.
	ETag string
	// LastModified is set for ErrNotModified and ErrUnverified, when known.
	LastModified time.Time
	// Cause is already sanitised by the driver: no key, query or secret.
	Cause string
}

// Error returns "<op>: <kind>: <cause>", without the last part when the
// cause is empty.
func (e *Error) Error() string {
	s := e.Op + ": " + e.Kind.Error()
	if e.Cause != "" {
		s += ": " + e.Cause
	}
	return s
}

// Unwrap returns the kind so errors.Is matches the sentinels.
func (e *Error) Unwrap() error { return e.Kind }
