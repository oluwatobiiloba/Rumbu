// Package sweeper aborts multipart uploads that nobody finished (ADR 0011
// section 5). A store lists every open upload of a bucket and does not say who
// started it, so this includes the uploads of other tools.
package sweeper

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

const (
	// firstWithin bounds the random wait before the first sweep. It keeps
	// replicas that start together apart.
	firstWithin = 5 * time.Minute
	// callTimeout bounds one call to the store.
	callTimeout = 30 * time.Second
	// maxPages bounds one sweep, so a listing that never ends cannot hold it.
	maxPages = 1000
	// maxFailures is how many aborts in a row may fail before a sweep gives
	// up. The store is then down, or RumbuFS may not abort. The next sweep leaves
	// these uploads out, so that they cannot hide the ones behind them.
	maxFailures = 5
)

// Results of one upload, as Options.Count gets them.
const (
	ResultAborted = "aborted"
	ResultFailed  = "failed"
	// ResultSkipped is an upload that RumbuFS cannot judge or cannot name: it has
	// no start date, or it is old and its key is not a valid one.
	ResultSkipped = "skipped"
)

// Store is one bucket to sweep.
type Store struct {
	Name    string
	Backend backend.Backend
}

// Options describe the sweeps. MaxAge is the age an upload may reach; Interval
// is the pause after a sweep.
type Options struct {
	Stores           []Store
	MaxAge, Interval time.Duration
	Audit            *audit.Logger
	Log              *slog.Logger
	Count            func(store, result string)
}

// Run sweeps every store until ctx ends. Each store has its own schedule, so
// one that is down does not hold up the others.
func Run(ctx context.Context, o Options) {
	var wg sync.WaitGroup
	for _, st := range o.Stores {
		wg.Go(func() {
			stuck := map[uploadRef]struct{}{}
			wait := rand.N(min(o.Interval, firstWithin)) //nolint:gosec // spreads the load, guards nothing.
			for {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
				o.sweep(ctx, st, stuck)
				wait = o.Interval
			}
		})
	}
	wg.Wait()
}

// uploadRef recognises an upload in a later sweep. Its ID would not do: R2
// returns another one in every listing.
type uploadRef struct {
	key       string
	initiated int64
}

func refOf(u backend.Upload) uploadRef { return uploadRef{u.Key, u.Initiated.UnixNano()} }

// tally is what one sweep did.
type tally struct {
	aborted, failed, skipped int
	// inRow are the uploads whose abort failed since the last one that worked.
	inRow []uploadRef
	// err is the last failure.
	err error
}

// sweep walks the open uploads of st once. stuck holds the uploads at which
// earlier sweeps gave up; it is emptied by a sweep that reaches the end, so
// they are tried again after that.
func (o Options) sweep(ctx context.Context, st Store, stuck map[uploadRef]struct{}) {
	defer func() {
		// Nothing above a goroutine recovers. The value is not logged: it could
		// hold a key.
		if p := recover(); p != nil {
			o.Log.LogAttrs(ctx, slog.LevelError, "multipart sweep panicked", slog.String("store", st.Name), slog.String("panic_type", fmt.Sprintf("%T", p)))
		}
	}()
	cutoff := time.Now().Add(-o.MaxAge)
	var t tally
	var next string
	var end bool
	for range maxPages {
		lctx, cancel := context.WithTimeout(ctx, callTimeout)
		page, err := st.Backend.ListMultipartUploads(lctx, backend.ListUploadsOptions{Token: next})
		cancel()
		if err != nil {
			t.err = err
			break
		}
		for _, u := range page.Uploads {
			if len(t.inRow) == maxFailures || ctx.Err() != nil {
				break
			}
			if _, ok := stuck[refOf(u)]; !ok {
				o.one(ctx, st, u, cutoff, &t)
			}
		}
		if len(t.inRow) == maxFailures || ctx.Err() != nil {
			break
		}
		if !page.Truncated {
			end = true
			break
		}
		next = page.NextToken
	}
	switch {
	case end:
		clear(stuck)
	case len(t.inRow) == maxFailures:
		for _, u := range t.inRow {
			stuck[u] = struct{}{}
		}
	}
	if ctx.Err() == nil { // a shutdown is not a failure.
		o.report(ctx, st, t)
	}
}

// one aborts u if it is older than cutoff.
func (o Options) one(ctx context.Context, st Store, u backend.Upload, cutoff time.Time, t *tally) {
	if u.Initiated.IsZero() {
		// Its age is unknown, not endless.
		t.skipped++
		o.Count(st.Name, ResultSkipped)
		return
	}
	if !u.Initiated.Before(cutoff) {
		return
	}
	k, err := key.Parse(u.Key)
	if err != nil {
		t.skipped++
		o.Count(st.Name, ResultSkipped)
		return
	}
	actx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	err = st.Backend.AbortMultipart(actx, k, u.ID)
	rec := audit.Record{
		Event: audit.EventUploadAbort, Outcome: audit.OutcomeAllow, Actor: audit.Actor{Type: "system", ID: "sweeper"},
		Store: st.Name, KeyHMAC: key.Ref{Store: st.Name, Key: k}.HMAC(),
	}
	switch {
	case err == nil:
		t.aborted++
		t.inRow = nil
		o.Count(st.Name, ResultAborted)
	case errors.Is(err, backend.ErrNoSuchUpload):
		t.inRow = nil
		return // finished or aborted since the listing, perhaps by another replica.
	case ctx.Err() != nil:
		return
	default:
		t.failed++
		t.inRow = append(t.inRow, refOf(u))
		t.err = err
		o.Count(st.Name, ResultFailed)
		rec.Outcome, rec.Reason = audit.OutcomeError, "backend_unavailable"
	}
	o.Audit.Emit(rec)
}

// report logs a sweep that did something, in one line. It names no key.
func (o Options) report(ctx context.Context, st Store, t tally) {
	if t.err == nil && t.aborted == 0 && t.skipped == 0 {
		return
	}
	level, msg := slog.LevelInfo, "old multipart uploads swept"
	attrs := []slog.Attr{
		slog.String("store", st.Name), slog.Int(ResultAborted, t.aborted), slog.Int(ResultFailed, t.failed), slog.Int(ResultSkipped, t.skipped),
	}
	if t.err != nil {
		level, msg = slog.LevelWarn, "multipart sweep did not finish cleanly"
		var be *backend.Error
		if errors.As(t.err, &be) {
			attrs = append(attrs, slog.String("op", be.Op), slog.String("kind", be.Kind.Error()), slog.String("cause", be.Cause))
		} else {
			attrs = append(attrs, slog.String("err_type", fmt.Sprintf("%T", t.err)))
		}
	}
	o.Log.LogAttrs(ctx, level, msg, attrs...)
}
