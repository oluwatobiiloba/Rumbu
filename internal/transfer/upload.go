// Package transfer moves object bodies between clients and a backend with
// bounded memory (ADR 0013): a global buffer budget, a cap on concurrent
// uploads, at most two parts in flight per upload, and an abort on any
// non-EOF read error.
package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

var (
	// ErrClientTimeout means a part took longer than PartReadTimeout to arrive.
	ErrClientTimeout = errors.New("client timed out sending the body")
	// ErrBodyBroken means the body ended early or failed (not a clean EOF).
	ErrBodyBroken = errors.New("request body broken")

	// ErrClientGone means the client's connection ended mid-body (a reset, or
	// the body ending short of its declared length). The HTTP layer maps it
	// to 499.
	ErrClientGone = errors.New("client went away mid-body")

	// ErrWorkerPanic is what a panic in a goroutine of a request becomes; the
	// handler maps it to 500 internal.
	ErrWorkerPanic = errors.New("a worker panicked")

	// ErrWriteConflict means a conditional write lost a race (R159): the
	// object changed between RumbuFS's HEAD and its write. Nothing was stored.
	ErrWriteConflict = errors.New("object changed during the write")
)

// Abort reasons passed to Hooks.Aborted.
const (
	reasonTimeout  = "client_timeout"
	reasonBroken   = "body_broken"
	reasonGone     = "client_gone"
	reasonTooLarge = "too_large"
	reasonBudget   = "budget"
	reasonBackend  = "backend"
	reasonCanceled = "canceled"
)

const partsInFlight = 2

// ReadDeadliner sets the read deadline of the connection the body comes from.
type ReadDeadliner interface{ SetReadDeadline(time.Time) error }

// PutResult is what a successful Put returns. Class and Visibility are the
// effective values of the stamped Meta, for the audit line.
type PutResult struct {
	Info       backend.ObjectInfo
	Meta       backend.Meta
	Class      backend.Class
	Visibility backend.Visibility
	// SHA256 is the hash of the body. Only PutChecked sets it.
	SHA256 [sha256.Size]byte
}

// Checks are the limits of one upload on top of the policy's.
type Checks struct {
	// MaxBytes is the size limit; 0 means none besides the policy's.
	MaxBytes int64
	// Head judges the start of the body: its first 64 KiB, or all of a shorter
	// one. It runs before the store hears of the upload, and its error ends
	// the upload and is returned as it is.
	Head func(head []byte) error
}

// Service writes objects through a Budget.
type Service struct {
	b     *Budget
	l     Limits
	newID func() string

	deadlineOnce sync.Once // ReadDeadlineFailed fires at most once

	parts sync.Pool // *[]byte, part buffers
	peeks sync.Pool // *[]byte, peekSize buffers
}

// NewService returns a Service. newID returns a fresh lowercase UUIDv7.
func NewService(b *Budget, l Limits, newID func() string) *Service {
	return &Service{b: b, l: l.withDefaults(), newID: newID}
}

// PartReadTimeout is how long one part of a body may take to arrive. A caller
// that reads the body itself before Put (the form fields) arms its deadline
// with it.
func (s *Service) PartReadTimeout() time.Duration { return s.l.PartReadTimeout }

func getBuf(p *sync.Pool, n int64) []byte {
	if v, ok := p.Get().(*[]byte); ok && int64(cap(*v)) >= n {
		return (*v)[:n]
	}
	return make([]byte, n)
}

func putBuf(p *sync.Pool, b []byte) { p.Put(&b) }

// Put stores body under k. size is the declared length, or -1 when unknown.
// It HEADs the existing object (unless req.Generated), decides the stamped
// metadata with pol (R42), then streams the body, which may not grow past
// pol's max_bytes for k (access.ErrAboveMaxBytes aborts the upload): a body that ends inside the first part goes out as one
// Put, anything longer as a multipart upload with parts of PartSizeFor bytes.
// rd may be nil, which leaves the body read without a time limit. When the rules
// refuse a write over an object, the result describes that object, for the audit.
func (s *Service) Put(ctx context.Context, be backend.Backend, pol *access.Policy, k key.Key, body io.Reader, size int64, contentType string, req access.WriteRequest, rd ReadDeadliner) (PutResult, error) {
	return s.put(ctx, be, pol, k, body, size, contentType, req, rd, Checks{})
}

// PutChecked is Put under c, and hashes the body.
func (s *Service) PutChecked(ctx context.Context, be backend.Backend, pol *access.Policy, k key.Key, body io.Reader, size int64, contentType string, req access.WriteRequest, rd ReadDeadliner, c Checks) (PutResult, error) {
	sum := sha256.New()
	res, err := s.put(ctx, be, pol, k, io.TeeReader(body, sum), size, contentType, req, rd, c)
	if err != nil {
		return PutResult{}, err
	}
	sum.Sum(res.SHA256[:0])
	return res, nil
}

func (s *Service) put(ctx context.Context, be backend.Backend, pol *access.Policy, k key.Key, body io.Reader, size int64, contentType string, req access.WriteRequest, rd ReadDeadliner, c Checks) (PutResult, error) {
	partSize, err := PartSizeFor(size, s.l.MaxParts)
	if err != nil {
		return PutResult{}, err
	}
	maxBytes := int64(math.MaxInt64)
	if mb := pol.Evaluate(k).MaxBytes; mb.Set {
		maxBytes = mb.Value
	}
	if c.MaxBytes > 0 {
		maxBytes = min(maxBytes, c.MaxBytes)
	}
	if size > maxBytes {
		return PutResult{}, access.ErrAboveMaxBytes
	}

	// A generated key is fresh, so there is nothing to HEAD.
	// A caller-chosen key that was HEADed also carries the write condition
	// (R159) when the store honours it: If-Match the HEAD's ETag, or
	// If-None-Match: * when the HEAD found nothing.
	var existing *backend.Meta
	var cond backend.WriteCondition
	if !req.Generated {
		info, err := be.Head(ctx, k, backend.Conditions{})
		switch {
		case err == nil:
			m := backend.DecodeMeta(info.Metadata)
			existing = &m
			cond.IfMatch = info.ETag
		case errors.Is(err, backend.ErrNotFound):
			cond.IfNoneMatch = true
		default:
			return PutResult{}, err
		}
	}
	meta, eff, err := pol.DecideWrite(k, existing, req)
	if err != nil {
		if existing == nil {
			return PutResult{}, err
		}
		now := pol.Effective(k, *existing)
		return PutResult{Meta: *existing, Class: now.Class, Visibility: now.Visibility}, err
	}
	meta.ID = s.newID()
	if !be.Capabilities().ConditionalPut || (cond.IfMatch == "" && !cond.IfNoneMatch) {
		cond = backend.WriteCondition{}
	}

	if rd != nil {
		defer func() { _ = rd.SetReadDeadline(time.Time{}) }()
	}

	u := &upload{
		s: s, be: be, k: k, body: body, rd: rd,
		size: size, partSize: partSize, maxBytes: maxBytes, head: c.Head,
		opts:     backend.PutOptions{ContentType: contentType, Metadata: meta.Encode(), Cond: cond},
		id:       meta.ID,
		inflight: make(chan struct{}, partsInFlight),
	}
	out, err := u.run(ctx)
	if err != nil {
		return PutResult{}, err
	}
	return PutResult{Info: out, Meta: meta, Class: eff.Class, Visibility: eff.Visibility}, nil
}

// part is a filled buffer. free returns it and its budget weight.
type part struct {
	data []byte
	free func()
}

type upload struct {
	s        *Service
	be       backend.Backend
	k        key.Key
	body     io.Reader
	rd       ReadDeadliner
	size     int64 // -1 when unknown
	partSize int64
	maxBytes int64              // the body may not exceed it
	head     func([]byte) error // judges the first peek; may be nil
	opts     backend.PutOptions // opts.Cond applies to a single Put only
	id       string             // the rumbufs-id this write stamped

	consumed int64
	slotHeld bool
	inflight chan struct{}
	uploadID string

	mu     sync.Mutex
	parts  []backend.CompletedPart
	err    error
	wg     sync.WaitGroup
	cancel context.CancelFunc
}

func (u *upload) setErr(err error) {
	u.mu.Lock()
	if u.err == nil {
		u.err = err
	}
	u.mu.Unlock()
	u.cancel()
}

func (u *upload) failed() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.err != nil
}

func (u *upload) known() bool { return u.size >= 0 }

func (u *upload) run(ctx context.Context) (out backend.ObjectInfo, err error) {
	uctx, cancel := context.WithCancel(ctx)
	defer cancel()
	u.cancel = cancel
	defer func() {
		if u.slotHeld {
			u.s.b.releaseSlot()
		}
	}()

	p, ended, err := u.readPart(uctx, 1)
	if err != nil {
		return backend.ObjectInfo{}, err
	}
	if ended {
		defer p.free()
		out, err = u.be.Put(uctx, u.k, bytes.NewReader(p.data), int64(len(p.data)), u.opts)
		out, err = u.settle(uctx, u.opts.Cond, out, err)
		return u.verified(uctx, "Put", out, err, int64(len(p.data)))
	}

	// The condition goes on CompleteMultipart, not on the upload's creation.
	cond := u.opts.Cond
	u.opts.Cond = backend.WriteCondition{}
	u.uploadID, err = u.be.CreateMultipart(uctx, u.k, u.opts)
	if err != nil {
		p.free()
		return backend.ObjectInfo{}, err
	}
	completed := false
	defer func() {
		if !completed {
			u.abort(ctx, err) // also runs on a panic, with err nil
		}
	}()
	n := int32(1)
	u.start(uctx, n, p)
loop:
	for !ended {
		select {
		case u.inflight <- struct{}{}:
			if u.failed() {
				<-u.inflight
				break loop
			}
		case <-uctx.Done():
			u.setErr(uctx.Err())
			break loop
		}
		next, e, err := u.readPart(uctx, int(n)+1)
		if err != nil {
			<-u.inflight
			u.setErr(err)
			break loop
		}
		ended = e
		if len(next.data) == 0 {
			next.free()
			<-u.inflight
			break loop
		}
		n++
		u.startHeld(uctx, n, next)
	}
	u.wg.Wait()

	if u.err != nil {
		return backend.ObjectInfo{}, u.err
	}
	slices.SortFunc(u.parts, func(a, b backend.CompletedPart) int { return int(a.Number) - int(b.Number) })
	out, err = u.be.CompleteMultipart(uctx, u.k, u.uploadID, u.parts, cond)
	out, err = u.settle(uctx, cond, out, err)
	out, err = u.verified(uctx, "CompleteMultipart", out, err, u.consumed)
	if err != nil {
		return backend.ObjectInfo{}, err
	}
	completed = true // an unverified complete is a success: never abort it
	return out, nil
}

// settle finds out what became of a write whose error does not say. The SDK
// retries writes, so one that landed but lost its response fails on the retry:
// a conditional write with a failed precondition, and a multipart Complete with
// ErrNoSuchUpload, with or without a condition. When the stored rumbufs-id is the
// one this write stamped, the write is ours and succeeded. Otherwise a failed
// precondition means the write lost a race (ErrWriteConflict), and a vanished
// upload stays the error it is. A write that carried IfMatch and found nothing
// (S3 may answer NoSuchKey when the key was deleted in the race window) is
// settled like a failed precondition. Any other result passes unchanged.
func (u *upload) settle(ctx context.Context, cond backend.WriteCondition, out backend.ObjectInfo, err error) (backend.ObjectInfo, error) {
	vanished := errors.Is(err, backend.ErrNoSuchUpload)
	lostRace := !cond.IsZero() && (errors.Is(err, backend.ErrPreconditionFailed) || (cond.IfMatch != "" && errors.Is(err, backend.ErrNotFound)))
	if !vanished && !lostRace {
		return out, err
	}
	hctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), u.s.l.AbortTimeout)
	defer cancel()
	info, herr := u.be.Head(hctx, u.k, backend.Conditions{})
	switch {
	case herr == nil && backend.DecodeMeta(info.Metadata).ID == u.id:
		return info, nil
	case herr != nil && !errors.Is(herr, backend.ErrNotFound):
		return backend.ObjectInfo{}, herr // nobody knows whether it is stored.
	case vanished:
		return backend.ObjectInfo{}, err
	}
	return backend.ObjectInfo{}, ErrWriteConflict
}

// verified turns a backend ErrUnverified from op into success: the write was
// accepted, so the result carries the bytes sent and the ETag and
// LastModified the error knows.
func (u *upload) verified(ctx context.Context, op string, out backend.ObjectInfo, err error, sent int64) (backend.ObjectInfo, error) {
	if !errors.Is(err, backend.ErrUnverified) {
		return out, err
	}
	out = backend.ObjectInfo{Size: sent}
	var be *backend.Error
	if errors.As(err, &be) {
		out.ETag, out.LastModified = be.ETag, be.LastModified
	}
	if h := u.s.b.h.PostWriteUnverified; h != nil {
		h(ctx, op)
	}
	return out, nil
}

// start takes an in-flight token for part 1 (always free) and uploads it.
func (u *upload) start(ctx context.Context, n int32, p part) {
	u.inflight <- struct{}{}
	u.startHeld(ctx, n, p)
}

// startHeld uploads a part in the background; the caller already holds an
// in-flight token, which the goroutine returns with the buffer.
func (u *upload) startHeld(ctx context.Context, n int32, p part) {
	u.wg.Add(1)
	go func() {
		defer u.wg.Done()
		defer func() { p.free(); <-u.inflight }()
		defer func() {
			if recover() != nil {
				u.setErr(ErrWorkerPanic)
			}
		}()
		etag, err := u.be.UploadPart(ctx, u.k, u.uploadID, n, bytes.NewReader(p.data), int64(len(p.data)))
		if err != nil {
			u.setErr(err)
			return
		}
		u.mu.Lock()
		u.parts = append(u.parts, backend.CompletedPart{Number: n, ETag: etag})
		u.mu.Unlock()
	}()
}

// abort aborts the multipart upload on a fresh context: the request context
// is usually the reason we are here.
func (u *upload) abort(reqCtx context.Context, cause error) {
	actx, cancel := context.WithTimeout(context.Background(), u.s.l.AbortTimeout)
	defer cancel()
	if aerr := u.be.AbortMultipart(actx, u.k, u.uploadID); aerr != nil && u.s.b.h.AbortFailed != nil {
		u.s.b.h.AbortFailed(aerr)
	}
	if h := u.s.b.h.Aborted; h != nil {
		h(abortReason(reqCtx, cause))
	}
}

func abortReason(reqCtx context.Context, err error) string {
	switch {
	case errors.Is(err, ErrClientTimeout):
		return reasonTimeout
	case errors.Is(err, ErrClientGone):
		return reasonGone
	case errors.Is(err, ErrBodyBroken), errors.Is(err, ErrFormFieldAfterFile), errors.Is(err, ErrMultipleFiles):
		return reasonBroken
	case errors.Is(err, ErrTooLarge), errors.Is(err, access.ErrAboveMaxBytes):
		return reasonTooLarge
	case errors.Is(err, ErrBudgetExhausted):
		return reasonBudget
	case reqCtx.Err() != nil, errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return reasonCanceled
	}
	return reasonBackend
}

// readPart reads the next part. It reads a peek first, then takes budget
// weight (late acquire), then fills the buffer. A part that ends inside the
// peek needs no weight. ended reports that the body is finished.
func (u *upload) readPart(ctx context.Context, number int) (part, bool, error) {
	limit := u.partSize
	if u.known() {
		limit = min(limit, u.size-u.consumed)
	}
	// The deadline covers only the time spent reading: it is armed before the
	// peek and again before the fill (after the waits), and disarmed on return
	// so a stale one cannot fire during the backend call.
	arm := func() {
		if u.rd != nil {
			if err := u.rd.SetReadDeadline(time.Now().Add(u.s.l.PartReadTimeout)); err != nil {
				u.s.deadlineOnce.Do(func() {
					if h := u.s.b.h.ReadDeadlineFailed; h != nil {
						h(err)
					}
				})
			}
		}
	}
	if u.rd != nil {
		defer func() { _ = u.rd.SetReadDeadline(time.Time{}) }()
	}
	arm()

	pk := getBuf(&u.s.peeks, peekSize)
	want := min(int64(peekSize), limit)
	n, err := readFill(u.body, pk[:want])
	if err = u.readErr(err, int64(n) < limit); err != nil && !errors.Is(err, io.EOF) {
		putBuf(&u.s.peeks, pk)
		return part{}, false, err
	}
	u.consumed += int64(n)
	if u.consumed > u.maxBytes {
		putBuf(&u.s.peeks, pk)
		return part{}, false, access.ErrAboveMaxBytes
	}
	eof := errors.Is(err, io.EOF)
	if n > 0 && number > u.s.l.MaxParts {
		putBuf(&u.s.peeks, pk)
		return part{}, false, ErrTooLarge
	}
	if number == 1 && u.head != nil {
		if err := u.head(pk[:n]); err != nil {
			putBuf(&u.s.peeks, pk)
			return part{}, false, err
		}
	}
	// The slot is taken late (an idle connection holds nothing): once the
	// first bytes have arrived and a backend write is certain.
	if number == 1 {
		if err := u.s.b.acquireSlot(ctx); err != nil {
			putBuf(&u.s.peeks, pk)
			return part{}, false, err
		}
		u.slotHeld = true
	}
	if eof || int64(n) == limit {
		ended, err := u.ended(eof)
		if err != nil {
			putBuf(&u.s.peeks, pk)
			return part{}, false, err
		}
		return part{data: pk[:n], free: func() { putBuf(&u.s.peeks, pk) }}, ended, nil
	}

	if err := u.acquireBuf(ctx, number); err != nil {
		putBuf(&u.s.peeks, pk)
		return part{}, false, err
	}
	buf := getBuf(&u.s.parts, u.partSize)
	free := func() { putBuf(&u.s.parts, buf); u.s.b.release(u.partSize) }
	handed := false
	defer func() {
		if !handed {
			free() // error return or panic
		}
	}()
	copy(buf, pk[:n])
	putBuf(&u.s.peeks, pk)
	arm() // the waits above are not the client's time
	m, err := readFill(u.body, buf[n:limit])
	if err = u.readErr(err, int64(n+m) < limit); err != nil && !errors.Is(err, io.EOF) {
		return part{}, false, err
	}
	u.consumed += int64(m)
	if u.consumed > u.maxBytes {
		return part{}, false, access.ErrAboveMaxBytes
	}
	got := n + m
	ended, err := u.ended(errors.Is(err, io.EOF))
	if err != nil {
		return part{}, false, err
	}
	handed = true
	return part{data: buf[:got], free: free}, ended, nil
}

// acquireBuf takes budget weight for a part buffer. The first part may wait.
// A later part never waits while the upload holds a buffer (hold and wait
// would starve other uploads): it tries without blocking, and on failure
// waits for the other in-flight part to finish, which frees its buffer, and
// then waits for the budget holding nothing.
func (u *upload) acquireBuf(ctx context.Context, number int) error {
	if number == 1 {
		return u.s.b.acquire(ctx, u.partSize)
	}
	if u.s.b.tryAcquire(u.partSize) {
		return nil
	}
	// The caller holds one in-flight token; taking the other means no other
	// part is in flight.
	select {
	case u.inflight <- struct{}{}:
		<-u.inflight
	case <-ctx.Done():
		return ctx.Err()
	}
	return u.s.b.acquire(ctx, u.partSize)
}

// ended says whether the body is finished once a part's reads are done. This
// is the one place that checks a known length: EOF before size bytes, or more
// than size bytes, is a broken body.
func (u *upload) ended(eof bool) (bool, error) {
	if !u.known() {
		return eof, nil
	}
	if (eof && u.consumed != u.size) || u.consumed > u.size {
		return false, ErrBodyBroken
	}
	return u.consumed == u.size, nil
}

// readErr classifies a body read error. A clean io.EOF stays io.EOF for an
// unknown length; for a known length, EOF before the declared bytes (short) is
// a broken body.
func (u *upload) readErr(err error, short bool) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, os.ErrDeadlineExceeded):
		return ErrClientTimeout
	case errors.Is(err, ErrClientTimeout), errors.Is(err, ErrClientGone),
		errors.Is(err, ErrFormFieldAfterFile), errors.Is(err, ErrMultipleFiles),
		errors.Is(err, ErrFormFieldsTooLarge), errors.Is(err, ErrFormInvalid):
		return err
	case errors.Is(err, io.EOF):
		if u.known() && short {
			return ErrBodyBroken
		}
		return io.EOF
	case IsGone(err):
		return ErrClientGone
	}
	return ErrBodyBroken
}

func isTimeout(err error) bool { return errors.Is(err, os.ErrDeadlineExceeded) }

// IsGone reports a connection the client ended: net/http gives
// io.ErrUnexpectedEOF when a Content-Length body stops early.
func IsGone(err error) bool {
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, net.ErrClosed)
}

// readFill reads until buf is full or the reader returns an error. Unlike
// io.ReadFull it returns the reader's own error unchanged, so a clean io.EOF
// and io.ErrUnexpectedEOF stay distinguishable.
func readFill(r io.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
