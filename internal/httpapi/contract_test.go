package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pb33f/libopenapi"
	validator "github.com/pb33f/libopenapi-validator"
	"github.com/pb33f/libopenapi-validator/config"
	v3 "github.com/pb33f/libopenapi/datamodel/high/v3"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/listing"
	"github.com/oluwatobiiloba/rumbufs/internal/obs"
	"github.com/oluwatobiiloba/rumbufs/internal/publicroute"
	"github.com/oluwatobiiloba/rumbufs/internal/ratelimit"
	"github.com/oluwatobiiloba/rumbufs/internal/token"
	"github.com/oluwatobiiloba/rumbufs/internal/transfer"
)

const specFile = "../../api/openapi.yaml"

// syncBuf is a bytes.Buffer that is safe for concurrent writers.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *syncBuf) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.Reset()
}

// harness is a fully wired server over memfake for the tests in this package.
type harness struct {
	t        *testing.T
	h        http.Handler
	mem      *memfake.Fake
	other    *memfake.Fake
	timeouts Timeouts
	audit    *syncBuf
	logs     *syncBuf
	metrics  *obs.Metrics
	ready    *Readiness
	apiKey   string
	deps     Deps
	entries  []auth.Entry
	limits   transfer.Limits
	policies map[string]*access.Policy
	public   publicroute.Settings
	// reusable allows presigned PUTs on a store without conditional_put.
	reusable bool
	// signing is the token key ring, clock its time and tokens the rest of the
	// token routes' settings (rebuild sets Ring).
	signing []token.Key
	clock   func() time.Time
	tokens  TokenSettings
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	key.Init([]byte("0123456789abcdef0123456789abcdef"))
	apiKey, stored, err := auth.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, hash, err := auth.ParseStored(stored)
	if err != nil {
		t.Fatal(err)
	}
	hn := &harness{
		t: t, mem: memfake.New(), other: memfake.New(), audit: &syncBuf{}, logs: &syncBuf{}, metrics: obs.NewMetrics(), apiKey: apiKey,
		limits: transfer.DefaultLimits(),
		entries: []auth.Entry{{
			ID: id, Hash: hash, Scopes: []auth.Scope{auth.ObjectsRead, auth.ObjectsWrite, auth.ObjectsDelete}, All: true, AllStores: true,
		}},
	}
	hn.limits.AcquireWait = 50 * time.Millisecond
	hn.public = publicroute.Settings{
		RateLimit:   ratelimit.Config{PerSecond: 1000, Burst: 1000, Clients: 100},
		NegativeTTL: 5 * time.Second, NegativeEntries: 100,
	}
	hn.signing = []token.Key{{ID: "k1", Secret: []byte("signing-key-one-0123456789abcdef")}}
	hn.clock = time.Now
	hn.tokens = TokenSettings{
		Caps:            token.DefaultCaps(),
		RateLimit:       ratelimit.Config{PerSecond: 1000, Burst: 1000, Clients: 100},
		UploadRateLimit: ratelimit.Config{PerSecond: 1000, Burst: 1000, Clients: 100},
		IntakeTTL:       token.DefaultTTL,
	}
	hn.ready = NewReadiness(map[string]Checker{"files": hn.mem}, func(store string, degraded bool) {
		val := 0.0
		if degraded {
			val = 1
		}
		hn.metrics.StoreDegraded.WithLabelValues(store).Set(val)
	})
	hn.rebuild()
	return hn
}

// rebuild wires the server from the harness fields: entries and limits.
func (hn *harness) rebuild() {
	hn.t.Helper()
	v, err := auth.NewVerifier(hn.entries)
	if err != nil {
		hn.t.Fatal(err)
	}
	log := obs.NewLogger(hn.logs, slog.LevelDebug)
	// The hooks mirror cmd/rumbufs/serve.go, which owns them in production.
	hooks := transfer.Hooks{
		PostWriteUnverified: func(ctx context.Context, op string) {
			log.LogAttrs(ctx, slog.LevelWarn, "write result unverified", append(LogAttrs(ctx), slog.String("op", op))...)
		},
	}
	codec, err := listing.NewCodec([][]byte{[]byte("0123456789abcdef0123456789abcdef")})
	if err != nil {
		hn.t.Fatal(err)
	}
	lsvc := listing.NewService(codec, listing.Limits{HopLimit: 10, SortedCalls: 20, SortCap: 10000}, listing.Hooks{
		Omitted: func(store, reason string, n int) {
			hn.metrics.ListOmittedKeys.WithLabelValues(store, reason).Add(float64(n))
		},
		GuardTrip: func(ctx context.Context, store, guard string) {
			hn.metrics.ListGuardTrips.WithLabelValues(store, guard).Inc()
			log.LogAttrs(ctx, slog.LevelWarn, "list guard tripped", slog.String("request_id", RequestID(ctx)), slog.String("store", store), slog.String("guard", guard))
		},
	})
	hn.tokens.Ring = hn.ring(hn.signing...)
	hn.deps = Deps{
		Listing:         lsvc,
		Tokens:          hn.tokens,
		Stores:          map[string]backend.Backend{"files": hn.mem, "other": hn.other},
		Verifier:        v,
		Transfer:        transfer.NewService(transfer.NewBudget(hn.limits, hooks), hn.limits, newV7),
		Audit:           audit.NewLogger(hn.audit, "r1", false, time.Now),
		Log:             log,
		Timeouts:        hn.timeouts,
		Metrics:         hn.metrics,
		Readiness:       hn.ready,
		Version:         "0.0.0-test",
		Policies:        hn.policies,
		ReusableUploads: map[string]bool{"files": hn.reusable},
		Public:          hn.public,
	}
	hn.h = New(hn.deps)
}

// ring builds a token ring on the harness clock.
func (hn *harness) ring(keys ...token.Key) *token.Ring {
	hn.t.Helper()
	r, err := token.NewRing(keys, func() time.Time { return hn.clock() })
	if err != nil {
		hn.t.Fatal(err)
	}
	return r
}

// do serves one request and returns the response and its body. checkContract
// runs on it unless the route is unknown to the spec (see do404).
func (hn *harness) do(method, target, authz string) (reply, []byte) {
	hn.t.Helper()
	rep, body := hn.serve(method, target, authz, "192.0.2.10:4000")
	checkContract(hn.t, httptest.NewRequest(method, target, nil), rep.http(), body) //nolint:bodyclose // http.NoBody; nothing to close.
	return rep, body
}

// reply is the part of a response that the tests read.
type reply struct {
	StatusCode int
	Header     http.Header
}

// http rebuilds an *http.Response for checkContract; the caller supplies the body.
func (r reply) http() *http.Response {
	return &http.Response{StatusCode: r.StatusCode, Header: r.Header, Body: http.NoBody}
}

// serve serves one request without contract checking.
func (hn *harness) serve(method, target, authz, remote string) (reply, []byte) {
	hn.t.Helper()
	r := newReq(method, target, remote)
	if authz != "" {
		r.Header.Set("Authorization", authz)
	}
	rec := serveReq(hn.h, r)
	return reply{rec.Code, rec.Header()}, rec.Body.Bytes()
}

func (hn *harness) bearer() string { return "Bearer " + hn.apiKey }

var (
	specOnce sync.Once
	specVal  validator.Validator
	specDoc  *v3.Document
	specErr  error
)

func loadSpec(t *testing.T) (validator.Validator, *v3.Document) {
	t.Helper()
	specOnce.Do(func() {
		raw, err := os.ReadFile(specFile)
		if err != nil {
			specErr = err
			return
		}
		doc, err := libopenapi.NewDocument(raw)
		if err != nil {
			specErr = err
			return
		}
		m, err := doc.BuildV3Model()
		if err != nil {
			specErr = err
			return
		}
		specDoc = &m.Model
		v, errs := validator.NewValidator(doc, config.WithFormatAssertions())
		if len(errs) > 0 {
			specErr = errs[0]
			return
		}
		specVal = v
	})
	if specErr != nil {
		t.Fatalf("BLOCKED: libopenapi-validator cannot load %s: %v", specFile, specErr)
	}
	return specVal, specDoc
}

var keyPaths = []*regexp.Regexp{
	regexp.MustCompile(`^(/v1/stores/[^/]+/objects/).+$`),
	regexp.MustCompile(`^(/v1/stores/[^/]+/access/).+$`),
	regexp.MustCompile(`^(/p/[^/]+/).+$`),
}

// rewriteKeyPath replaces the greedy key part of a path with one segment, as
// the schema cannot express the key grammar (C4).
func rewriteKeyPath(p string) string {
	for _, re := range keyPaths {
		if m := re.FindStringSubmatch(p); m != nil {
			return m[1] + "k"
		}
	}
	return p
}

func templateRegexp(tpl string) *regexp.Regexp {
	parts := strings.Split(tpl, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, "{") {
			parts[i] = "[^/]+"
		} else {
			parts[i] = regexp.QuoteMeta(p)
		}
	}
	return regexp.MustCompile("^" + strings.Join(parts, "/") + "$")
}

// specOperation finds the spec operation for a method and path.
func specOperation(t *testing.T, method, path string) *v3.Operation {
	t.Helper()
	_, doc := loadSpec(t)
	for tpl, item := range doc.Paths.PathItems.FromOldest() {
		if !templateRegexp(tpl).MatchString(path) {
			continue
		}
		if o, ok := item.GetOperations().Get(strings.ToLower(method)); ok {
			return o
		}
	}
	return nil
}

// checkContract validates a response against the OpenAPI contract. The key
// part of the path is rewritten to one segment first. HEAD checks only that
// the status is declared. Problem responses also get the ADR 0017 header and
// member checks.
func checkContract(t *testing.T, req *http.Request, resp *http.Response, body []byte) {
	t.Helper()
	v, _ := loadSpec(t)
	u := *req.URL
	u.Path, u.RawPath = rewriteKeyPath(req.URL.Path), ""
	u.RawQuery = ""
	cr := req.Clone(req.Context())
	cr.URL = &url.URL{Scheme: "http", Host: "127.0.0.1:8080", Path: u.Path}
	cr.Host = "127.0.0.1:8080"

	op := specOperation(t, req.Method, u.Path)
	if op == nil {
		t.Fatalf("BLOCKED: no spec operation matches %s %s", req.Method, u.Path)
	}
	exercised.add(op.OperationId, resp.StatusCode)
	if req.Method == http.MethodHead {
		code := strconv.Itoa(resp.StatusCode)
		if _, ok := op.Responses.Codes.Get(code); !ok && op.Responses.Default == nil {
			t.Errorf("HEAD %s: status %s is not declared", u.Path, code)
		}
	} else {
		r2 := *resp
		r2.Body = io.NopCloser(bytes.NewReader(body))
		if ok, errs := v.ValidateHttpResponse(cr, &r2); !ok {
			for _, e := range errs {
				t.Errorf("contract: %s %s -> %d: %s: %s", req.Method, u.Path, resp.StatusCode, e.Message, e.Reason)
			}
		}
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/problem+json") {
		checkProblemResponse(t, reply{resp.StatusCode, resp.Header}, body)
	}
}

// checkProblemResponse asserts the ADR 0017 section 2 wire rules.
func checkProblemResponse(t *testing.T, resp reply, body []byte) {
	t.Helper()
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("problem body is not JSON: %v", err)
	}
	if _, has := m["instance"]; has {
		t.Error("problem carries instance")
	}
	_, hasRetry := resp.Header["Retry-After"]
	// backend_unavailable carries Retry-After only when the store throttled.
	if want := m["code"] == "budget_exhausted" || m["code"] == "rate_limited"; hasRetry != want && (!hasRetry || m["code"] != "backend_unavailable") {
		t.Errorf("Retry-After present = %v, want %v for code %v", hasRetry, want, m["code"])
	}
	if hasRetry && resp.Header.Get("Retry-After") != "1" {
		t.Errorf("Retry-After = %q, want 1", resp.Header.Get("Retry-After"))
	}
}

func newReq(method, target, remote string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.RemoteAddr = remote
	return r
}

func serveReq(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}
