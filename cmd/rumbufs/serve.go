package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/s3"
	"github.com/oluwatobiiloba/rumbufs/internal/clientip"
	"github.com/oluwatobiiloba/rumbufs/internal/config"
	"github.com/oluwatobiiloba/rumbufs/internal/httpapi"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/listing"
	"github.com/oluwatobiiloba/rumbufs/internal/netx"
	"github.com/oluwatobiiloba/rumbufs/internal/obs"
	"github.com/oluwatobiiloba/rumbufs/internal/publicroute"
	"github.com/oluwatobiiloba/rumbufs/internal/sweeper"
	"github.com/oluwatobiiloba/rumbufs/internal/token"
	"github.com/oluwatobiiloba/rumbufs/internal/transfer"
)

// serveHooks let tests replace the S3 driver and learn the bound address.
type serveHooks struct {
	newBackend func(name string, c config.Store) (backend.Backend, error)
	listening  func(addr string)
}

func newS3(_ string, c config.Store) (backend.Backend, error) {
	return s3.New(s3.Config{
		Endpoint: c.Endpoint, PresignEndpoint: c.PresignEndpoint, Region: c.Region, Bucket: c.Bucket, PathStyle: c.PathStyle,
		AccessKeyID: string(c.AccessKeyID.Bytes()), SecretAccessKey: string(c.SecretAccessKey.Bytes()),
		Caps: c.Caps, Checksums: c.Checksums, MaxConns: c.MaxConnections,
	})
}

// backendResult is the fixed metric word for a backend call's outcome.
func backendResult(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, backend.ErrNotFound):
		return "not_found"
	case errors.Is(err, backend.ErrNotModified):
		return "not_modified"
	case errors.Is(err, backend.ErrPreconditionFailed):
		return "precondition_failed"
	case errors.Is(err, backend.ErrRangeNotSatisfiable):
		return "range_not_satisfiable"
	case errors.Is(err, backend.ErrThrottled):
		return "throttled"
	case errors.Is(err, backend.ErrUnavailable):
		return "unavailable"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	default:
		return "error"
	}
}

// readDeadlineFailed logs, at most once per Service (the transfer package
// calls it once), that the connection refused a read deadline: slow uploads
// are then not cut off. Only the error's type is logged, never its text.
func readDeadlineFailed(log *slog.Logger) func(error) {
	return func(err error) {
		log.Warn("read deadline unsupported; slow uploads are not cut off", slog.String("error_type", fmt.Sprintf("%T", err)))
	}
}

// postWriteUnverified logs a write the store accepted but could not confirm.
// The client still gets its 201. The line carries the request id, the store
// and the operation, never a key.
func postWriteUnverified(log *slog.Logger) func(context.Context, string) {
	return func(ctx context.Context, op string) {
		log.LogAttrs(ctx, slog.LevelWarn, "write result unverified", append(httpapi.LogAttrs(ctx), slog.String("op", op))...)
	}
}

// newListing builds the listing service from the cursor key ring, in ring
// order: the first key signs. Config already refuses a key that is not 32
// bytes; the check here is a backstop, and its message never shows a key.
func newListing(ring config.Ring, m *obs.Metrics, log *slog.Logger) (*listing.Service, error) {
	keys := make([][]byte, 0, len(ring))
	for _, k := range ring {
		keys = append(keys, k.Key.Bytes())
	}
	codec, err := listing.NewCodec(keys)
	if err != nil {
		return nil, errors.New("RUMBUFS_CURSOR_KEY must hold at least one key of exactly 32 bytes")
	}
	return listing.NewService(codec, listing.Limits{HopLimit: 10, SortedCalls: 20, SortCap: 10000}, listing.Hooks{
		Omitted: func(store, reason string, n int) {
			m.ListOmittedKeys.WithLabelValues(store, reason).Add(float64(n))
		},
		GuardTrip: func(ctx context.Context, store, guard string) {
			m.ListGuardTrips.WithLabelValues(store, guard).Inc()
			// Request id, store and guard only: never the key, prefix or cursor.
			log.LogAttrs(ctx, slog.LevelWarn, "list guard tripped",
				slog.String("request_id", httpapi.RequestID(ctx)), slog.String("store", store), slog.String("guard", guard))
		},
	}), nil
}

// newTokenRing builds the signed-token ring in ring order: the first key
// mints. Like newListing, its error never shows a key.
func newTokenRing(ring config.Ring) (*token.Ring, error) {
	keys := make([]token.Key, 0, len(ring))
	for _, k := range ring {
		keys = append(keys, token.Key{ID: k.ID, Secret: k.Key.Bytes()})
	}
	r, err := token.NewRing(keys, time.Now)
	if err != nil {
		return nil, fmt.Errorf("RUMBUFS_SIGNING_KEYS: %w", err)
	}
	return r, nil
}

// startSweeper runs the sweeper for the stores that allow it and returns a
// function that stops it and waits. It says at startup which stores it sweeps,
// because it also aborts the uploads of other tools.
func startSweeper(cfg *config.Config, stores map[string]backend.Backend, aud *audit.Logger, log *slog.Logger, m *obs.Metrics) (stop func()) {
	var swept []sweeper.Store
	var names []string
	for name, sc := range cfg.Stores {
		if sc.SweepMultipart {
			swept = append(swept, sweeper.Store{Name: name, Backend: stores[name]})
			names = append(names, name)
		}
	}
	if len(swept) == 0 {
		return func() {}
	}
	slices.Sort(names)
	log.Info("sweeping old multipart uploads, whoever started them",
		slog.String("stores", strings.Join(names, ",")), slog.String("max_age", cfg.Sweeper.MaxAge.String()), slog.String("interval", cfg.Sweeper.Interval.String()))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		sweeper.Run(ctx, sweeper.Options{
			Stores: swept, MaxAge: cfg.Sweeper.MaxAge, Interval: cfg.Sweeper.Interval, Audit: aud, Log: log,
			Count: func(store, result string) { m.SweptUploads.WithLabelValues(store, result).Inc() },
		})
	}()
	return func() { cancel(); <-done }
}

// inflight counts running handlers so shutdown can wait for them.
type inflight struct {
	wg sync.WaitGroup
	h  http.Handler
}

func (i *inflight) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	i.wg.Add(1)
	defer i.wg.Done()
	i.h.ServeHTTP(w, r)
}

// closeWait is how long shutdown waits for handlers to unwind after Close,
// so aborted multipart uploads are cleaned up before the process exits.
const closeWait = 5 * time.Second

func serve(ctx context.Context, environ []string, configFile string, stdout, stderr io.Writer, hooks serveHooks) int {
	host, _ := os.Hostname()
	cfg, warnings, err := config.Load(config.Sources{Environ: environ, ReadFile: os.ReadFile, Hostname: host, ConfigFile: configFile})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rumbufs: %v\n", err)
		return exitFailure
	}
	key.Init(cfg.LogHMACKey.Bytes())

	lw := obs.NewLineWriter(stdout)
	log := obs.NewLogger(lw, cfg.Log.Level)
	for _, w := range warnings {
		log.Warn("config warning", slog.String("warning", w))
	}
	m := obs.NewMetrics()

	newBackend := hooks.newBackend
	if newBackend == nil {
		newBackend = newS3
	}
	stores := map[string]backend.Backend{}
	policies := map[string]*access.Policy{}
	reusable := map[string]bool{}
	checkers := map[string]httpapi.Checker{}
	var drivers []backend.Backend // the raw drivers, closed after shutdown
	for name, sc := range cfg.Stores {
		b, err := newBackend(name, sc)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "rumbufs: store %q: cannot create the backend: %v\n", name, err)
			return exitFailure
		}
		drivers = append(drivers, b)
		b = backend.Instrument(b, func(op string, err error, _ time.Duration) {
			m.BackendRequests.WithLabelValues(name, op, backendResult(err)).Inc()
		})
		stores[name] = b
		policies[name] = sc.Policy
		reusable[name] = sc.ReusableUploadURLs
		checkers[name] = b
	}

	entries := make([]auth.Entry, 0, len(cfg.APIKeys))
	for _, e := range cfg.APIKeys {
		entries = append(entries, e)
	}
	verifier, err := auth.NewVerifier(entries)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rumbufs: %v\n", err)
		return exitFailure
	}

	limits := transfer.Limits{
		BudgetBytes:     int64(cfg.Transfer.BufferBudgetMiB) << 20,
		MaxUploads:      cfg.Transfer.MaxConcurrentUploads,
		PartReadTimeout: cfg.Transfer.PartReadTimeout,
	}
	budget := transfer.NewBudget(limits, transfer.Hooks{
		InUse:     func(n int64) { m.BufferInUse.Set(float64(n)) },
		Exhausted: m.BudgetExhausted.Inc,
		Aborted:   func(reason string) { m.UploadsAborted.WithLabelValues(reason).Inc() },
		AbortFailed: func(err error) {
			// Only the error's type: the message could carry driver detail.
			log.Warn("multipart abort failed", slog.String("error_type", fmt.Sprintf("%T", err)))
		},
		InFlight:            func(n int) { m.UploadsInFlight.Set(float64(n)) },
		ReadDeadlineFailed:  readDeadlineFailed(log),
		PostWriteUnverified: postWriteUnverified(log),
	})
	svc := transfer.NewService(budget, limits, func() string { return uuid.Must(uuid.NewV7()).String() })

	listSvc, err := newListing(cfg.CursorKeys, m, log)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rumbufs: %v\n", err)
		return exitFailure
	}

	tokens, err := newTokenRing(cfg.SigningKeys)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rumbufs: %v\n", err)
		return exitFailure
	}

	aud := audit.NewLogger(lw, cfg.Audit.Replica, cfg.Audit.RawIP, time.Now)
	aud.Emit(audit.Record{
		Event: "config.load", Outcome: audit.OutcomeAllow,
		Actor: audit.Actor{Type: "system", ID: "startup"},
	})

	ln, err := net.Listen("tcp", cfg.Server.Addr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rumbufs: cannot listen on %s\n", cfg.Server.Addr)
		return exitFailure
	}
	ln = netx.Listener(ln)
	if hooks.listening != nil {
		hooks.listening(ln.Addr().String())
	}

	ready := httpapi.NewReadiness(checkers, func(store string, degraded bool) {
		v := 0.0
		if degraded {
			v = 1
		}
		m.StoreDegraded.WithLabelValues(store).Set(v)
	})
	readyCtx, stopReady := context.WithCancel(context.Background())
	readyDone := make(chan struct{})
	go func() { defer close(readyDone); ready.Run(readyCtx) }()
	stopSweeper := startSweeper(cfg, stores, aud, log, m)

	handler := &inflight{h: httpapi.New(httpapi.Deps{
		Stores: stores, Policies: policies, ReusableUploads: reusable, Verifier: verifier, Transfer: svc, Audit: aud, Log: log,
		Metrics: m, Readiness: ready, Version: version, Listing: listSvc,
		Timeouts: httpapi.Timeouts(cfg.Server.Timeouts),
		ClientIP: clientip.New(cfg.Server.TrustedProxies, cfg.Server.ClientIPHeader),
		Public: publicroute.Settings{
			RateLimit: cfg.Public.RateLimit, NegativeTTL: cfg.Public.NegativeTTL, NegativeEntries: cfg.Public.NegativeEntries,
		},
		Tokens: httpapi.TokenSettings{
			Ring: tokens, Caps: cfg.Tokens.Caps, RateLimit: cfg.Tokens.RateLimit, CORSOrigins: cfg.Tokens.CORSOrigins,
			UploadRateLimit: cfg.Tokens.UploadRateLimit, IntakeTTL: cfg.Tokens.IntakeDefaultTTL,
		},
	})}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		// Requests must outlive the signal context so a drain lets them finish.
		BaseContext: func(net.Listener) context.Context { return context.Background() },
	}

	sigCtx, stopSig := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT)
	defer stopSig()
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	code := exitOK
	select {
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("server stopped", slog.String("error_type", fmt.Sprintf("%T", err)))
			code = exitFailure
		}
	case <-sigCtx.Done():
		// Restore default signal handling now, so a second SIGTERM or SIGINT
		// terminates the process during the drain or shutdown.
		stopSig()
		log.Info("shutting down")
		ready.Drain()
		time.Sleep(cfg.Server.DrainDelay)
		shCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
		if err := srv.Shutdown(shCtx); err != nil {
			log.Warn("shutdown timed out; closing connections")
			_ = srv.Close()
			waitFor(&handler.wg, closeWait)
		}
		cancel()
	}
	stopReady()
	<-readyDone
	stopSweeper()
	for _, b := range drivers {
		if c, ok := b.(interface{ Close() }); ok {
			c.Close()
		}
	}
	return code
}

// waitFor waits for wg for at most d.
func waitFor(wg *sync.WaitGroup, d time.Duration) {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
	}
}
