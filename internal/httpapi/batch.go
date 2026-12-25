package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

const (
	maxBatchBody = 4 << 20
	maxBatchKeys = 1000
)

type batchBody struct {
	Keys []string `json:"keys"`
}

// batchItem is one distinct key of a batch. code is empty while the key is
// still to be deleted or once it was; orig is the request text, kept for a
// key that did not parse.
type batchItem struct {
	k    key.Key
	orig string
	code Code
}

// batchDeleteObjects is POST /v1/stores/{store}/batch-delete. A key outside
// the credential's prefixes rejects the whole request before any backend
// call (C18); an invalid or reserved key and a failed delete are per-key
// errors. The operation declares no capability. Idempotency-Key is ignored.
func (s *server) batchDeleteObjects(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepareStore(w, r, auth.ObjectsDelete)
	if !ok {
		return
	}
	var body batchBody
	if !decodeJSON(w, r, maxBatchBody, &body) {
		return
	}
	switch n := len(body.Keys); {
	case n == 0:
		writeProblem(w, r, CodeInvalidRequest, "keys must hold at least one key.")
		return
	case n > maxBatchKeys:
		writeProblem(w, r, CodePayloadTooLarge, "A batch holds at most 1000 keys.")
		return
	}

	// Distinct keys in order of first appearance.
	seen := make(map[string]bool, len(body.Keys))
	var items []batchItem
	for _, raw := range body.Keys {
		if seen[raw] {
			continue
		}
		seen[raw] = true
		k, err := key.Parse(raw)
		if err != nil {
			items = append(items, batchItem{orig: raw, code: CodeInvalidKey})
			continue
		}
		items = append(items, batchItem{k: k, orig: raw})
	}
	for i, it := range items {
		switch {
		case it.code != "":
		case it.k.IsReserved():
			items[i].code = CodeReservedPrefix
		case !o.p.AllowsKey(it.k):
			s.deny(w, r, s.keyRecord(r, o, it.k), CodePrefixNotAllowed, "The API key may not use one of the keys.")
			return
		}
	}
	var todo []key.Key
	for _, it := range items {
		if it.code == "" {
			todo = append(todo, it.k)
			continue
		}
		if it.code == CodeReservedPrefix {
			s.audit.Emit(s.denyRecord(s.keyRecord(r, o, it.k), CodeReservedPrefix))
		}
	}

	outcomes := s.transfer.DeleteMany(r.Context(), o.be, todo)
	// Every outcome is audited whatever became of the request: a delete that
	// happened always has its line (C29).
	n := 0
	failed := map[Code]int{}
	first := map[Code]error{}
	for i, it := range items {
		if it.code != "" {
			continue
		}
		out := outcomes[n]
		n++
		if out.Err != nil {
			code := CodeBackendUnavailable // also for a delete the context cut short: its state is unconfirmed.
			if !errors.Is(out.Err, context.Canceled) && !errors.Is(out.Err, context.DeadlineExceeded) {
				if c, _ := problemFor(out.Err); c != CodeBackendUnavailable {
					code = CodeInternal
				}
				if failed[code]++; failed[code] == 1 {
					first[code] = out.Err
				}
			}
			items[i].code = code
			s.audit.Emit(s.keyRecordEvent(r, o, it.k, audit.EventObjectDelete, audit.OutcomeError, string(code)))
			continue
		}
		s.auditDelete(r, o, it.k, out.Existing)
	}
	// An outage fails every key: one line per code, not one per key.
	for _, code := range []Code{CodeBackendUnavailable, CodeInternal} {
		if failed[code] > 0 {
			s.logFailure(r, code, first[code], slog.Int("keys", failed[code]))
		}
	}
	if r.Context().Err() != nil {
		if !routeTimedOut(r.Context()) {
			markGone(r)
			return
		}
		s.routeTimeout(r)
		writeProblem(w, r, CodeBackendUnavailable, "The request took too long.")
		return
	}

	res, err := batchResultJSON(items)
	if err != nil {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(res)))
	h.Set("Cache-Control", "no-store")
	_, _ = w.Write(res) //nolint:gosec // JSON from json.Marshal, served as application/json.
}

// keyRecordEvent starts an audit record of event for k.
func (s *server) keyRecordEvent(r *http.Request, o *objReq, k key.Key, event, outcome, reason string) audit.Record {
	rec := s.keyRecord(r, o, k)
	rec.Event, rec.Outcome, rec.Reason = event, outcome, reason
	return rec
}

// auditDelete writes the allow record of a delete; existing is nil when the
// object was already gone.
func (s *server) auditDelete(r *http.Request, o *objReq, k key.Key, existing *backend.ObjectInfo) {
	rec := s.keyRecordEvent(r, o, k, audit.EventObjectDelete, audit.OutcomeAllow, "")
	if existing != nil {
		meta := backend.DecodeMeta(existing.Metadata)
		eff := o.pol.Effective(k, meta)
		rec.ObjectID, rec.Class, rec.Visibility = meta.ID, eff.Class.String(), eff.Visibility.String()
	}
	s.audit.Emit(rec)
}
