package transfer

import (
	"context"
	"errors"
	"sync"
	"time"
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
	// InFlight gets the number of uploads that hold a slot, after every change.
	InFlight func(n int)
}

// Budget is the process-wide buffer budget and the cap on concurrent uploads.
type Budget struct {
	l Limits
	h Hooks

	mu      sync.Mutex
	used    int64
	uploads int
	changed chan struct{} // closed and replaced on every release
}

// NewBudget returns an empty budget.
func NewBudget(l Limits, h Hooks) *Budget {
	return &Budget{l: l.withDefaults(), h: h, changed: make(chan struct{})}
}

// InUse returns the buffer bytes currently held.
func (b *Budget) InUse() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// wait runs try (under the lock) until it succeeds. It gives up after
// AcquireWait with ErrBudgetExhausted, or at once with ctx.Err() when ctx ends.
func (b *Budget) wait(ctx context.Context, try func() bool) error {
	var timer *time.Timer
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		b.mu.Lock()
		ok := try()
		ch := b.changed
		b.mu.Unlock()
		if ok {
			return nil
		}
		if timer == nil {
			timer = time.NewTimer(b.l.AcquireWait)
			defer timer.Stop()
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			if b.h.Exhausted != nil {
				b.h.Exhausted()
			}
			return ErrBudgetExhausted
		}
	}
}

func (b *Budget) wake() {
	close(b.changed)
	b.changed = make(chan struct{})
}

// acquire takes n bytes of buffer budget.
func (b *Budget) acquire(ctx context.Context, n int64) error {
	return b.wait(ctx, func() bool {
		if b.used+n > b.l.BudgetBytes {
			return false
		}
		b.used += n
		if b.h.InUse != nil {
			b.h.InUse(b.used)
		}
		return true
	})
}

func (b *Budget) release(n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= n
	if b.h.InUse != nil {
		b.h.InUse(b.used)
	}
	b.wake()
}

// acquireSlot takes one concurrent-upload slot.
func (b *Budget) acquireSlot(ctx context.Context) error {
	return b.wait(ctx, func() bool {
		if b.uploads >= b.l.MaxUploads {
			return false
		}
		b.uploads++
		if b.h.InFlight != nil {
			b.h.InFlight(b.uploads)
		}
		return true
	})
}

func (b *Budget) releaseSlot() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.uploads--
	if b.h.InFlight != nil {
		b.h.InFlight(b.uploads)
	}
	b.wake()
}
