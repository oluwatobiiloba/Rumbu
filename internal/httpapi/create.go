package httpapi

import (
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/transfer"
)

// generatedID makes the id inside a generated key. A test replaces it to know
// the key in advance.
var generatedID = newV7

// isForm reports whether the request body is multipart/form-data.
func isForm(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mt == "multipart/form-data"
}

// openUpload finds the file of an upload request: the raw body, or the file
// part of a form, whose fields it reads first. size is -1 when unknown.
func (s *server) openUpload(w http.ResponseWriter, r *http.Request) (form *transfer.Form, body io.Reader, contentType string, size int64, err error) {
	contentType = r.Header.Get("Content-Type")
	if !isForm(r) {
		if contentType == "" {
			contentType = defaultContentType
		}
		return nil, r.Body, contentType, r.ContentLength, nil
	}
	// OpenForm reads the fields before the upload arms its own deadline, so the
	// connection gets the part timeout here, and none after.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(s.transfer.PartReadTimeout()))
	f, err := transfer.OpenForm(r.Body, contentType)
	_ = rc.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, nil, "", 0, err
	}
	return f, f.File, f.ContentType, -1, nil
}

// createObject is POST /v1/stores/{store}/objects. The check order: scope and
// store (1 to 3), the body (4: a form is opened up to its file part), the key
// (5 to 7: the prefix grammar, the generated key, the reserved prefix and the
// credential's prefixes), the access values (8) and the one service call
// (10). Idempotency-Key is accepted and ignored (R82). There is no route
// timeout: the body streams for as long as its parts keep arriving.
func (s *server) createObject(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepareStore(w, r, auth.ObjectsWrite)
	if !ok {
		return
	}
	form, body, contentType, size, err := s.openUpload(w, r)
	if err != nil {
		s.fail(w, r, o, audit.EventObjectWrite, err)
		return
	}

	q := r.URL.Query()
	if len(q["prefix"]) > 1 {
		writeProblem(w, r, CodeInvalidRequest, "A query parameter is repeated.")
		return
	}
	prefix, err := key.ParsePrefix(q.Get("prefix"))
	if err != nil {
		writeProblem(w, r, CodeInvalidKey, "The prefix is not valid.")
		return
	}
	k, err := key.Generated(prefix, generatedID())
	if err != nil {
		writeProblem(w, r, CodeInvalidKey, "The prefix is not valid.")
		return
	}
	setObject(r, o.store, k)
	o.k = k
	if k.IsReserved() {
		s.deny(w, r, s.objRecord(r, o, "", "", ""), CodeReservedPrefix, "The prefix is reserved.")
		return
	}
	if !o.p.AllowsKey(k) {
		s.deny(w, r, s.objRecord(r, o, "", "", ""), CodePrefixNotAllowed, "The API key may not use this prefix.")
		return
	}

	var req access.WriteRequest
	if form != nil {
		if len(r.Header.Values("Rumbufs-Visibility")) > 0 || len(r.Header.Values("Rumbufs-Classification")) > 0 {
			writeProblem(w, r, CodeInvalidRequest, "A form upload sends visibility and classification as form fields, not headers.")
			return
		}
		if req, ok = formAccess(w, r, form); !ok {
			return
		}
		req.Filename = form.Filename
	} else if req, ok = accessHeaders(w, r); !ok {
		return
	}
	req.Generated = true
	if !s.checkWriteRequest(w, r, o, req, size, contentType) {
		return
	}

	res, err := s.transfer.Put(r.Context(), o.be, o.pol, k, body, size, contentType, req, http.NewResponseController(w))
	if err != nil {
		s.fail(w, r, o, audit.EventObjectWrite, err)
		return
	}
	rec := s.objRecord(r, o, audit.EventObjectWrite, audit.OutcomeAllow, "")
	rec.ObjectID, rec.Class, rec.Visibility = res.Meta.ID, res.Class.String(), res.Visibility.String()
	s.audit.Emit(rec)
	s.forgetPublic(o.store, k, res.Visibility)

	if res.Info.ContentType == "" {
		res.Info.ContentType = contentType
	}
	out, err := objectInfoJSON(k, res.Info, res.Meta.ID)
	if err != nil {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return
	}
	writeObjectInfo(w, http.StatusCreated, out)
}

// formAccess reads the visibility and classification fields of a form.
func formAccess(w http.ResponseWriter, r *http.Request, f *transfer.Form) (access.WriteRequest, bool) {
	var req access.WriteRequest
	if f.VisibilitySet {
		vis, ok := backend.LookupVisibility(f.Visibility)
		if !ok {
			writeProblem(w, r, CodeInvalidRequest, "The visibility field is not a valid visibility.")
			return req, false
		}
		req.Visibility, req.VisibilitySet = vis, true
	}
	if f.ClassificationSet {
		class, ok := backend.LookupClass(f.Classification)
		if !ok {
			writeProblem(w, r, CodeInvalidRequest, "The classification field is not a valid classification.")
			return req, false
		}
		req.Class = class
	}
	return req, true
}
