package transfer

import (
	"context"
	"errors"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
)

// ErrBudgetExhausted means the buffer budget or the upload cap stayed full for
// the whole wait. The HTTP layer maps it to 503 budget_exhausted.
var ErrBudgetExhausted = errors.New("buffer budget exhausted")

// Limits are the transfer limits. A zero field in a Limits handed to
// NewBudget or NewService takes the default from DefaultLimits.
type Limits struct {
	BudgetBytes     int64
	MaxUploads      int
	PartReadTimeout time.Duration
	AcquireWait     time.Duration
	AbortTimeout    time.Duration
	MaxParts        int
	// MaxSingleCopy is the largest object a server-side Copy may move; above
	// it the caller needs the index (ErrRequiresIndex).
	MaxSingleCopy int64
}

// DefaultLimits returns the ADR 0013 values.
func DefaultLimits() Limits {
	return Limits{
		BudgetBytes:     64 * miB,
		MaxUploads:      16,
		PartReadTimeout: 60 * time.Second,
		AcquireWait:     time.Second,
		AbortTimeout:    30 * time.Second,
		MaxParts:        10000,
		MaxSingleCopy:   5 * 1024 * miB, // 5 GiB
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.BudgetBytes <= 0 {
		l.BudgetBytes = d.BudgetBytes
	}
	if l.MaxUploads <= 0 {
		l.MaxUploads = d.MaxUploads
	}
	if l.PartReadTimeout <= 0 {
		l.PartReadTimeout = d.PartReadTimeout
	}
	if l.AcquireWait <= 0 {
		l.AcquireWait = d.AcquireWait
	}
	if l.AbortTimeout <= 0 {
		l.AbortTimeout = d.AbortTimeout
	}
	if l.MaxParts <= 0 {
		l.MaxParts = d.MaxParts
	}
	if l.MaxSingleCopy <= 0 {
		l.MaxSingleCopy = d.MaxSingleCopy
	}
	return l
}

// Hooks let the caller observe the transfer path. A nil func is a no-op.
type Hooks struct {
	// InUse gets the buffer bytes held, after every change.
	InUse func(bytes int64)
	// Exhausted runs when a wait ends in ErrBudgetExhausted.
	Exhausted func()
	// Aborted runs when a started multipart upload is aborted, with one of
	// client_timeout, body_broken, too_large, budget, backend, canceled.
	Aborted func(reason string)
	// AbortFailed runs with the error when AbortMultipart itself failed, so
	// the caller can log the orphaned upload.
	AbortFailed func(err error)
	// InFlight gets the number of uploads that hold a slot, after every change.
	InFlight func(n int)
	// ReadDeadlineFailed runs with the error when setting the connection's
	// read deadline failed, at most once per Service.
	ReadDeadlineFailed func(err error)
	// PostWriteUnverified runs when the backend accepted a write (op is Put,
	// CompleteMultipart or Copy) but could not confirm its result.
	PostWriteUnverified func(ctx context.Context, op string)
}

// Budget is the process-wide buffer budget and the cap on concurrent uploads.
type Budget struct {
	l     Limits
	h     Hooks
	bytes *semaphore.Weighted
	slots *semaphore.Weighted

	mu      sync.Mutex // orders the counters with their hooks
	used    int64
	uploads int
}

// NewBudget returns an empty budget.
func NewBudget(l Limits, h Hooks) *Budget {
	l = l.withDefaults()
	return &Budget{
		l: l, h: h,
		bytes: semaphore.NewWeighted(l.BudgetBytes),
		slots: semaphore.NewWeighted(int64(l.MaxUploads)),
	}
}

// InUse returns the buffer bytes currently held.
func (b *Budget) InUse() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// take acquires n from sem, waiting at most AcquireWait. It returns ctx.Err()
// when ctx ended first and ErrBudgetExhausted when the wait ran out.
func (b *Budget) take(ctx context.Context, sem *semaphore.Weighted, n int64) error {
	wctx, cancel := context.WithTimeout(ctx, b.l.AcquireWait)
	err := sem.Acquire(wctx, n)
	cancel()
	if err == nil {
		return nil
	}
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	if b.h.Exhausted != nil {
		b.h.Exhausted()
	}
	return ErrBudgetExhausted
}

// acquire takes n bytes of buffer budget.
func (b *Budget) acquire(ctx context.Context, n int64) error {
	if err := b.take(ctx, b.bytes, n); err != nil {
		return err
	}
	b.held(n)
	return nil
}

// tryAcquire takes n bytes of buffer budget only if it is free right now.
func (b *Budget) tryAcquire(n int64) bool {
	if !b.bytes.TryAcquire(n) {
		return false
	}
	b.held(n)
	return true
}

func (b *Budget) held(n int64) {
	b.mu.Lock()
	b.used += n
	if b.h.InUse != nil {
		b.h.InUse(b.used)
	}
	b.mu.Unlock()
}

func (b *Budget) release(n int64) {
	b.mu.Lock()
	b.used -= n
	if b.h.InUse != nil {
		b.h.InUse(b.used)
	}
	b.mu.Unlock()
	b.bytes.Release(n)
}

// acquireSlot takes one concurrent-upload slot.
func (b *Budget) acquireSlot(ctx context.Context) error {
	if err := b.take(ctx, b.slots, 1); err != nil {
		return err
	}
	b.mu.Lock()
	b.uploads++
	if b.h.InFlight != nil {
		b.h.InFlight(b.uploads)
	}
	b.mu.Unlock()
	return nil
}

func (b *Budget) releaseSlot() {
	b.mu.Lock()
	b.uploads--
	if b.h.InFlight != nil {
		b.h.InFlight(b.uploads)
	}
	b.mu.Unlock()
	b.slots.Release(1)
}
