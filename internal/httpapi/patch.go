package httpapi

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/transfer"
)

const (
	// maxPatchBody is the JSON limit of patchObjectMetadata.
	maxPatchBody = 16 << 10
	// maxHeaderValue is the longest value a content header may be given.
	maxHeaderValue = 1024
)

// patchField is one member of a MetadataPatch: absent (set false), null, or
// a string.
type patchField struct {
	set, null bool
	val       string
}

func (f *patchField) UnmarshalJSON(b []byte) error {
	f.set = true
	if string(b) == "null" {
		f.null = true
		return nil
	}
	return json.Unmarshal(b, &f.val)
}

// patchBody is the request of patchObjectMetadata (spec schema MetadataPatch).
type patchBody struct {
	ContentType        patchField `json:"content_type"`
	CacheControl       patchField `json:"cache_control"`
	ContentDisposition patchField `json:"content_disposition"`
	ContentEncoding    patchField `json:"content_encoding"`
	ContentLanguage    patchField `json:"content_language"`
	Expires            patchField `json:"expires"`
}

// validFieldValue reports whether v may be an HTTP field value: no control
// character but tab, no DEL, and at most maxHeaderValue bytes.
func validFieldValue(v string) bool {
	if len(v) > maxHeaderValue {
		return false
	}
	for i := range len(v) {
		if c := v[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

var errPatchValue = errors.New("invalid patch value")

// headerPatch validates the patch (check-order step 8) and turns it into a
// transfer.HeaderPatch: a null member becomes a pointer to "".
func (b *patchBody) headerPatch() (transfer.HeaderPatch, error) {
	var p transfer.HeaderPatch
	fields := []struct {
		f   patchField
		dst **string
		chk func(string) (string, bool)
	}{
		{b.ContentType, &p.ContentType, func(v string) (string, bool) {
			_, _, err := mime.ParseMediaType(v)
			return v, err == nil
		}},
		{b.CacheControl, &p.CacheControl, nil},
		{b.ContentDisposition, &p.ContentDisposition, nil},
		{b.ContentEncoding, &p.ContentEncoding, nil},
		{b.ContentLanguage, &p.ContentLanguage, nil},
		{b.Expires, &p.Expires, func(v string) (string, bool) {
			t, err := time.Parse(time.RFC3339, v)
			return t.UTC().Format(http.TimeFormat), err == nil
		}},
	}
	present := false
	for _, f := range fields {
		if !f.f.set {
			continue
		}
		present = true
		v := ""
		if !f.f.null {
			v = f.f.val
			if !validFieldValue(v) {
				return p, errPatchValue
			}
			if f.chk != nil {
				var ok bool
				if v, ok = f.chk(v); !ok {
					return p, errPatchValue
				}
			}
		}
		*f.dst = &v
	}
	if !present {
		return p, errPatchValue
	}
	return p, nil
}

// patchObjectMetadata is PATCH /v1/stores/{store}/objects/{key}. The check
// order: scope, store, key (2 to 7), the body (4), its values (8), the
// capability (9) and the one service call (10).
func (s *server) patchObjectMetadata(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepare(w, r, auth.ObjectsWrite, false)
	if !ok {
		return
	}
	var body patchBody
	if !decodeJSON(w, r, maxPatchBody, &body) {
		return
	}
	patch, err := body.headerPatch()
	if err != nil {
		writeProblem(w, r, CodeInvalidRequest, "The patch has no member, or a member value is not valid.")
		return
	}
	if ct := patch.ContentType; ct != nil {
		checked := *ct
		if checked == "" { // a cleared type leaves the object as octet-stream, which a rule may refuse.
			checked = "application/octet-stream"
		}
		if err := o.pol.CheckContent(o.k, -1, checked); err != nil {
			s.fail(w, r, o, audit.EventObjectWrite, err)
			return
		}
	}
	if !s.requireCap(w, r, o, "CopyReplaceMetadata", audit.EventObjectWrite) {
		return
	}
	ctx, cancel := detached(r) // the copy finishes even when the client leaves.
	defer cancel()
	o.detached = true
	res, err := s.transfer.PatchHeaders(ctx, o.be, o.pol, o.k, patch)
	if err != nil {
		o.objectID = res.Meta.ID // "" when the object was never read: 404.
		s.copyFail(w, r, o, audit.EventObjectWrite, err)
		return
	}
	rec := s.objRecord(r, o, audit.EventObjectWrite, audit.OutcomeAllow, "")
	rec.ObjectID, rec.Class, rec.Visibility = res.Meta.ID, res.Class.String(), res.Visibility.String()
	s.audit.Emit(rec)

	out, err := objectInfoJSON(o.k, res.Info, res.Meta.ID)
	if err != nil {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return
	}
	writeObjectInfo(w, http.StatusOK, out)
}

// writeObjectInfo answers with an ObjectInfo body.
func writeObjectInfo(w http.ResponseWriter, status int, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body) //nolint:gosec // JSON from json.Marshal, served as application/json.
}
