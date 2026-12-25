package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

// maxAccessBody is the JSON limit of patchObjectAccess.
const maxAccessBody = 16 << 10

// accessPatchBody is the request of patchObjectAccess (spec schema AccessPatch).
type accessPatchBody struct {
	Visibility     *string `json:"visibility"`
	Classification *string `json:"classification"`
}

var errAccessPatch = errors.New("invalid access patch")

// change validates the body (check-order step 8) and turns it into an
// access.AccessChange. A member must be one of the enum values, and at least
// one must be present.
func (b accessPatchBody) change() (access.AccessChange, error) {
	var c access.AccessChange
	if b.Visibility == nil && b.Classification == nil {
		return c, errAccessPatch
	}
	if b.Visibility != nil {
		v, ok := backend.LookupVisibility(*b.Visibility)
		if !ok {
			return c, errAccessPatch
		}
		c.Visibility, c.VisibilitySet = v, true
	}
	if b.Classification != nil {
		cl, ok := backend.LookupClass(*b.Classification)
		if !ok {
			return c, errAccessPatch
		}
		c.Class = cl
	}
	return c, nil
}

// accessInfo is the AccessInfo schema.
type accessInfo struct {
	Visibility           string `json:"visibility"`
	Classification       string `json:"classification"`
	ClassificationSource string `json:"classification_source"`
}

// newAccessInfo renders an effective access; nil gives nil.
func newAccessInfo(eff *access.Effective) *accessInfo {
	if eff == nil {
		return nil
	}
	return &accessInfo{eff.Visibility.String(), eff.Class.String(), eff.Source.String()}
}

// accessInfoJSON renders an AccessInfo body.
func accessInfoJSON(eff access.Effective) ([]byte, error) {
	return json.Marshal(newAccessInfo(&eff))
}

// getObjectAccess is GET /v1/stores/{store}/access/{key}. It is not audited.
func (s *server) getObjectAccess(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepare(w, r, auth.ObjectsRead, false)
	if !ok {
		return
	}
	info, err := o.be.Head(r.Context(), o.k, backend.Conditions{})
	if err != nil {
		s.fail(w, r, o, "", err)
		return
	}
	out, err := accessInfoJSON(o.pol.Effective(o.k, backend.DecodeMeta(info.Metadata)))
	if err != nil {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return
	}
	writeObjectInfo(w, http.StatusOK, out)
}

// patchObjectAccess is PATCH /v1/stores/{store}/access/{key}. The check
// order: scope, store, key (2 to 7) around the body (4), its values (8), the
// config-only access check (8a), the capabilities (9) and the one service
// call (10), which runs to the end even when the client leaves.
func (s *server) patchObjectAccess(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepare(w, r, auth.AccessWrite, false)
	if !ok {
		return
	}
	var body accessPatchBody
	if !decodeJSON(w, r, maxAccessBody, &body) {
		return
	}
	change, err := body.change()
	if err != nil {
		writeProblem(w, r, CodeInvalidRequest, "The patch has no member, or a member value is not valid.")
		return
	}
	if change.VisibilitySet && change.Visibility == backend.Public {
		req := access.WriteRequest{Visibility: backend.Public, VisibilitySet: true}
		if err := o.pol.CheckWriteRequest(o.k, req, o.p.Has(auth.AccessWrite)); err != nil {
			s.fail(w, r, o, audit.EventAccessChange, err)
			return
		}
	}
	if !s.requireCap(w, r, o, "ServerSideCopy", audit.EventAccessChange) || !s.requireCap(w, r, o, "CopyReplaceMetadata", audit.EventAccessChange) {
		return
	}

	ctx, cancel := detached(r)
	defer cancel()
	o.detached = true
	res, err := s.transfer.SetAccess(ctx, o.be, o.pol, o.k, change)
	if err != nil {
		o.objectID, o.seen = res.Meta.ID, res.Eff // empty when the object was never read: 404.
		s.copyFail(w, r, o, audit.EventAccessChange, err)
		return
	}
	rec := s.objRecord(r, o, audit.EventAccessChange, audit.OutcomeAllow, "")
	rec.ObjectID, rec.Class, rec.Visibility = res.Meta.ID, res.Eff.Class.String(), res.Eff.Visibility.String()
	s.audit.Emit(rec)
	s.forgetPublic(o.store, o.k, res.Eff.Visibility)

	out, err := accessInfoJSON(res.Eff)
	if err != nil {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return
	}
	writeObjectInfo(w, http.StatusOK, out)
}
