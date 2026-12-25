package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sync/errgroup"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/listing"
	"github.com/oluwatobiiloba/rumbufs/internal/transfer"
)

const (
	maxListLimit = 1000
	// maxAccessLimit is the page cap with include=access, which costs a HEAD
	// per file (C11); headWorkers is how many run at once.
	maxAccessLimit = 100
	headWorkers    = 8
)

// listParams are the query parameters the route knows. A repeated one is a
// 400; any other parameter is ignored.
var listParams = []string{"prefix", "delimiter", "cursor", "limit", "sort", "order", "q", "visibility", "include"}

// listObjects serves GET /v1/stores/{store}/objects. The check order is the
// global one: scope and store (steps 1 to 3), the prefix grammar, reserved
// prefix and prefix allowance (5 to 7), every other parameter (8), the
// capability (9), then the one service call (10). A listing writes no audit
// record except a denial (C29).
func (s *server) listObjects(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepareStore(w, r, auth.ObjectsRead)
	if !ok {
		return
	}
	q := r.URL.Query()
	pre, err := key.ParsePrefix(q.Get("prefix"))
	if err != nil {
		writeProblem(w, r, CodeInvalidKey, "The prefix is not valid.")
		return
	}
	if pre.IsReserved() {
		s.deny(w, r, s.record(r, o.p, "", "", "", o.store), CodeReservedPrefix, "The prefix is in a reserved prefix.")
		return
	}
	if !o.p.AllowsPrefix(pre) {
		s.deny(w, r, s.record(r, o.p, "", "", "", o.store), CodePrefixNotAllowed, "The API key may not list this prefix.")
		return
	}

	req, includeAccess, code, detail := listRequest(q)
	if code != "" {
		writeProblem(w, r, code, detail)
		return
	}
	req.Store, req.Prefix = o.store, pre
	if !s.requireCap(w, r, o, "ListContinuation", "") {
		return
	}

	page, err := s.listing.List(r.Context(), o.be, req)
	if err != nil {
		s.listFail(w, r, err)
		return
	}
	entries := make([]listEntry, len(page.Entries))
	for i, e := range page.Entries {
		entries[i] = listEntry{Entry: e}
	}
	if includeAccess {
		if entries, err = s.withAccess(r.Context(), o, entries); err != nil {
			s.listFail(w, r, err)
			return
		}
	}
	body, err := listPageJSON(entries, page.NextCursor)
	if err != nil {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "private, no-store")
	_, _ = w.Write(body) //nolint:gosec // JSON from json.Marshal, served as application/json.
}

// listRequest validates step 8: every parameter but the prefix. It returns a
// problem code and its fixed detail on the first failure.
func listRequest(q url.Values) (req listing.Request, includeAccess bool, code Code, detail string) {
	bad := func(d string) (listing.Request, bool, Code, string) {
		return listing.Request{}, false, CodeInvalidRequest, d
	}
	for _, name := range listParams {
		if len(q[name]) > 1 {
			return bad("A query parameter is repeated.")
		}
	}
	if v, has := q["include"]; has {
		if v[0] != "access" {
			return bad("include must be access.")
		}
		includeAccess = true
	}
	limitCap := maxListLimit
	if includeAccess {
		limitCap = maxAccessLimit
	}
	req.Limit = limitCap
	if v, has := q["limit"]; has {
		n, err := strconv.ParseInt(v[0], 10, 64)
		switch {
		case errors.Is(err, strconv.ErrRange) && n > 0:
			n = int64(limitCap) // an integer too large for int64 is still above the cap.
		case err != nil || n < 1:
			return bad("limit must be a positive integer.")
		}
		req.Limit = int(min(n, int64(limitCap)))
	}
	if v, has := q["delimiter"]; has {
		r, size := utf8.DecodeRuneInString(v[0])
		if v[0] == "" || size != len(v[0]) || r == utf8.RuneError || unicode.IsControl(r) {
			return bad("delimiter must be one printable character.")
		}
		req.Delimiter = v[0]
	}
	if v, has := q["sort"]; has {
		switch v[0] {
		case "name", "size", "modified":
			req.Sort = v[0]
		default:
			return bad("sort must be name, size or modified.")
		}
		if o, has := q["order"]; has {
			switch o[0] {
			case "asc":
			case "desc":
				req.Desc = true
			default:
				return bad("order must be asc or desc.")
			}
		}
	}
	if _, has := q["q"]; has {
		return listing.Request{}, false, CodeRequiresIndex, "Search needs an index, which this version does not have."
	}
	if _, has := q["visibility"]; has {
		return listing.Request{}, false, CodeRequiresIndex, "A visibility filter needs an index, which this version does not have."
	}
	req.Cursor = q.Get("cursor")
	return req, includeAccess, "", ""
}

// listEntry is a listing entry and, with include=access, its effective access.
type listEntry struct {
	listing.Entry
	Access *access.Effective
}

// withAccess adds the effective access to each file entry from a HEAD per
// file, 8 at a time on the request context (C11). Folders get none. A file
// whose HEAD finds nothing has gone since the listing and is dropped; any
// other failure fails the page. Order is kept.
func (s *server) withAccess(ctx context.Context, o *objReq, entries []listEntry) ([]listEntry, error) {
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(headWorkers)
	gone := make([]bool, len(entries))
	for i := range entries {
		if entries[i].Folder {
			continue
		}
		g.Go(func() (err error) {
			defer func() {
				if recover() != nil { // nothing above a goroutine recovers.
					err = transfer.ErrWorkerPanic
				}
			}()
			if ctx.Err() != nil {
				return nil // an earlier HEAD failed: start no new one.
			}
			info, err := o.be.Head(ctx, entries[i].Key, backend.Conditions{})
			switch {
			case errors.Is(err, backend.ErrNotFound):
				gone[i] = true
			case err != nil:
				if !errors.Is(err, backend.ErrThrottled) && !errors.Is(err, backend.ErrUnavailable) {
					// Any other failure is a 503 here (C11), never a 500.
					// The original cause is kept: the driver already sanitised it.
					cause := ""
					var be *backend.Error
					if errors.As(err, &be) {
						cause = be.Cause
					}
					err = &backend.Error{Op: "Head", Kind: backend.ErrUnavailable, Cause: cause}
				}
				return err
			default:
				eff := o.pol.Effective(entries[i].Key, backend.DecodeMeta(info.Metadata))
				entries[i].Access = &eff
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	kept := entries[:0]
	for i, e := range entries {
		if !gone[i] {
			kept = append(kept, e)
		}
	}
	return kept, nil
}

// listFail answers a listing error. Nothing is audited and no log line
// carries a key, prefix or cursor: a refused cursor logs its reason word only.
func (s *server) listFail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, listing.ErrCursorInvalid):
		s.log.LogAttrs(r.Context(), slog.LevelInfo, "list cursor refused",
			slog.String("request_id", requestIDFrom(r.Context())), slog.String("reason", listing.Reason(err)))
		writeProblem(w, r, CodeCursorInvalid, "The cursor is not valid.")
		return
	case errors.Is(err, listing.ErrCursorTooLong):
		writeProblem(w, r, CodeInvalidRequest, "The names here are too long for a cursor. Use a shorter prefix or another limit.")
		return
	case errors.Is(err, listing.ErrSortRequiresIndex):
		writeProblem(w, r, CodeSortRequiresIndex, "The folder is too large to sort without an index.")
		return
	case errors.Is(err, listing.ErrListGuard):
		// The guard trip hook has counted and logged it.
		writeProblem(w, r, CodeBackendUnavailable, "The listing could not be completed.")
		return
	}
	timedOut := routeTimedOut(r.Context())
	if r.Context().Err() != nil && !timedOut {
		markGone(r)
		return
	}
	code, detail := problemFor(err)
	if timedOut {
		code, detail = CodeBackendUnavailable, "The request took too long."
		s.routeTimeout(r)
	} else if catalogue[code].Status >= 500 {
		s.logFailure(r, code, err)
	}
	if errors.Is(err, backend.ErrThrottled) {
		w.Header().Set("Retry-After", "1")
	}
	writeProblem(w, r, code, detail)
}
