package httpapi

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"unicode"
	"unicode/utf8"

	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/listing"
)

const maxListLimit = 1000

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

	req, code, detail := listRequest(q)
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
	body, err := listPageJSON(page)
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
func listRequest(q url.Values) (req listing.Request, code Code, detail string) {
	bad := func(d string) (listing.Request, Code, string) { return listing.Request{}, CodeInvalidRequest, d }
	for _, name := range listParams {
		if len(q[name]) > 1 {
			return bad("A query parameter is repeated.")
		}
	}
	req.Limit = maxListLimit
	if v, has := q["limit"]; has {
		n, err := strconv.ParseInt(v[0], 10, 64)
		switch {
		case errors.Is(err, strconv.ErrRange) && n > 0:
			n = maxListLimit // an integer too large for int64 is still above the cap.
		case err != nil || n < 1:
			return bad("limit must be a positive integer.")
		}
		req.Limit = int(min(n, maxListLimit))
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
		return listing.Request{}, CodeRequiresIndex, "Search needs an index, which this version does not have."
	}
	if _, has := q["visibility"]; has {
		return listing.Request{}, CodeRequiresIndex, "A visibility filter needs an index, which this version does not have."
	}
	if _, has := q["include"]; has {
		return bad("include is not supported.")
	}
	req.Cursor = q.Get("cursor")
	return req, "", ""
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
