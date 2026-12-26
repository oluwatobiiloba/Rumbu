package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/token"
	"github.com/oluwatobiiloba/rumbu/internal/transfer"
)

const (
	// maxPartsBody is the JSON limit of the part lists: 10,000 parts with
	// their ETags fit in it.
	maxPartsBody = 1 << 20
	// maxPartURLs is how many part URLs one request may ask for (spec schema
	// PartUrlsRequest).
	maxPartURLs = 1000
)

// createMultipartBody is the request of createMultipart (spec schema
// CreateMultipartRequest).
type createMultipartBody struct {
	presignPutBody
	MaxBytes *int64   `json:"max_bytes"`
	Types    []string `json:"types"`
}

// check runs step 8 of the check order, the parameters. It returns the
// request, or a code and its detail.
func (b createMultipartBody) check() (d directRequest, code Code, detail string) {
	if d, code, detail = b.presignPutBody.check(); code != "" {
		return d, code, detail
	}
	switch {
	case d.size < 1:
		return d, CodeInvalidRequest, "size is required and must be at least 1."
	case b.MaxBytes != nil && *b.MaxBytes < d.size:
		return d, CodeInvalidRequest, "max_bytes is below size."
	}
	if detail = checkTypes(b.Types); detail != "" {
		return d, CodeInvalidRequest, detail
	}
	if b.Types != nil && !access.TypeIn(b.Types, d.contentType) {
		return d, CodeInvalidRequest, "content_type is not one of types."
	}
	d.types = b.Types
	if b.MaxBytes != nil {
		d.maxBytes = *b.MaxBytes
	}
	return d, "", ""
}

// createMultipart is POST /v1/stores/{store}/multipart: it starts an upload
// for one new object, with its access names on it, and returns the token for
// the steps that follow.
func (s *server) createMultipart(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepareStore(w, r, auth.ObjectsWrite)
	if !ok {
		return
	}
	var body createMultipartBody
	if !decodeJSON(w, r, maxMintBody, &body) || !s.bodyKey(w, r, o, body.Key) {
		return
	}
	d, code, detail := body.check()
	if code != "" {
		writeProblem(w, r, code, detail)
		return
	}
	g, ok := s.grantDirect(w, r, o, d, transfer.MaxDirectMultipart, "A multipart upload stores at most 5 TiB.")
	if !ok {
		return
	}
	if g.eff.Visibility == backend.Public && d.size > transfer.MaxDirectPut {
		// Complete could not copy it to make it public (R186).
		s.audit.Emit(s.objRecord(r, o, audit.EventTokenMint, audit.OutcomeError, string(CodeRequiresIndex)))
		writeProblemStatus(w, r, CodeRequiresIndex, http.StatusNotImplemented, "A public upload stores at most 5 GiB without an index.")
		return
	}
	if !s.newDirectObject(w, r, o, &g) {
		return
	}

	// The store may start the upload although the client has left, so the call
	// is not cancelled with the request: its answer is needed to abort.
	ctx, cancel := detached(r)
	defer cancel()
	uploadID, err := o.be.CreateMultipart(ctx, o.k, backend.PutOptions{ContentType: d.contentType, Metadata: g.stamp.Encode()})
	if err != nil {
		s.fail(w, r, o, audit.EventTokenMint, err)
		return
	}
	var tok string
	var expires time.Time
	var out []byte
	if err = r.Context().Err(); err == nil {
		tok, expires, err = s.mintDirect(o, d, g, uploadID)
	}
	if err == nil {
		partSize, _ := transfer.DirectParts(d.size)
		out, err = json.Marshal(struct {
			UploadToken string `json:"upload_token"`
			PartSize    int64  `json:"part_size"`
			ExpiresAt   string `json:"expires_at"`
		}{tok, partSize, expires.UTC().Format(time.RFC3339)})
	}
	if err != nil {
		s.transfer.DropUpload(o.be, o.k, uploadID)
		s.failMint(w, r, o, err)
		return
	}
	s.auditDirectMint(r, o, g)
	writeObjectInfo(w, http.StatusCreated, out)
}

// partURLsBody is the request of getMultipartPartUrls (spec schema
// PartUrlsRequest).
type partURLsBody struct {
	PartNumbers []int32 `json:"part_numbers"`
}

type partURL struct {
	PartNumber int32             `json:"part_number"`
	URL        string            `json:"url"`
	Headers    map[string]string `json:"headers,omitempty"`
}

// multipartPartURLs is POST /v1/u/{token}/parts: provider URLs for parts of
// the token's upload. They live as long as the token. It makes no store call.
func (s *server) multipartPartURLs(w http.ResponseWriter, r *http.Request) {
	u, o, ok := s.directToken(w, r)
	if !ok {
		return
	}
	// A URL is a new grant, so the rules for direct uploads count as at mint.
	ev, class := o.pol.Evaluate(o.k), o.pol.Effective(o.k, backend.Meta{Class: u.Class}).Class
	if u.UploadID == "" || !s.directFits(ev, class, u) || o.pol.CheckPresign(o.k, class, true) != nil || !o.be.Capabilities().Presign {
		s.refuseDirect(w, r, o, CodeTokenInvalid)
		return
	}
	var body partURLsBody
	if !decodeJSON(w, r, maxPartsBody, &body) {
		return
	}
	if len(body.PartNumbers) < 1 || len(body.PartNumbers) > maxPartURLs {
		writeProblem(w, r, CodeInvalidRequest, "part_numbers must hold 1 to 1,000 numbers.")
		return
	}
	_, count := transfer.DirectParts(u.Size)
	for _, n := range body.PartNumbers {
		if n < 1 || n > count {
			writeProblem(w, r, CodeInvalidRequest, "part_numbers has a part that the declared size does not need.")
			return
		}
	}
	left := s.tokens.Ring.Left(u)
	if left < backend.MinPresignTTL {
		s.refuseDirect(w, r, o, CodeTokenExpired)
		return
	}
	var out struct {
		Parts []partURL `json:"parts"`
	}
	var raw []byte
	var err error
	for _, n := range body.PartNumbers {
		var p backend.PresignedRequest
		if p, err = o.be.PresignPart(r.Context(), o.k, u.UploadID, n, left); err != nil {
			break
		}
		out.Parts = append(out.Parts, partURL{PartNumber: n, URL: p.URL, Headers: p.Headers})
	}
	if err == nil {
		raw, err = json.Marshal(out)
	}
	if err != nil {
		s.fail(w, r, o, "", err)
		return
	}
	writeObjectInfo(w, http.StatusOK, raw)
}

// completeBody is the request of completeUpload for a multipart upload (spec
// schema CompleteRequest).
type completeBody struct {
	Parts []struct {
		PartNumber int32  `json:"part_number"`
		ETag       string `json:"etag"`
	} `json:"parts"`
}

func (b completeBody) list() []backend.CompletedPart {
	out := make([]backend.CompletedPart, len(b.Parts))
	for i, p := range b.Parts {
		out[i] = backend.CompletedPart{Number: p.PartNumber, ETag: p.ETag}
	}
	return out
}

// abortMultipart is DELETE /v1/u/{token}: it drops the token's upload and its
// parts. It grants nothing, so a rule that became stricter does not stop it. A
// finished object is not touched.
func (s *server) abortMultipart(w http.ResponseWriter, r *http.Request) {
	u, o, ok := s.directToken(w, r)
	if !ok {
		return
	}
	if u.UploadID == "" {
		s.refuseDirect(w, r, o, CodeTokenInvalid)
		return
	}
	ctx, cancel := detached(r)
	defer cancel()
	o.detached = true
	switch err := o.be.AbortMultipart(ctx, o.k, u.UploadID); {
	case errors.Is(err, backend.ErrNoSuchUpload):
		writeProblem(w, r, CodeNotFound, "The upload was finished or aborted before.")
		return
	case err != nil:
		s.fail(w, r, o, audit.EventUploadAbort, err)
		return
	}
	s.audit.Emit(s.objRecord(r, o, audit.EventUploadAbort, audit.OutcomeAllow, ""))
	w.WriteHeader(http.StatusNoContent)
}

// directToken runs steps 2 to 5 of the token routes' check order for the steps
// that follow a direct mint: the token itself, then what it names. It answers
// the refusal itself.
func (s *server) directToken(w http.ResponseWriter, r *http.Request) (token.Upload, *objReq, bool) {
	u, actor, ok := s.uploadToken(w, r, token.Direct)
	if !ok {
		return u, nil, false
	}
	o := &objReq{actor: actor, store: u.Store, be: s.stores[u.Store], pol: s.policy(u.Store), k: u.Key, objectID: u.ObjectID}
	setObject(r, o.store, o.k)
	if o.be == nil || o.checkName(o.k, nil) != nil || o.k.IsReserved() || o.k.IsFolderMarker() || (u.UploadID != "" && u.Size < 1) {
		s.refuseDirect(w, r, o, CodeTokenInvalid)
		return u, nil, false
	}
	return u, o, true
}

// refuseDirect answers 401 for a direct token that verified.
func (s *server) refuseDirect(w http.ResponseWriter, r *http.Request, o *objReq, c Code) {
	s.refuseToken(w, r, s.refusedRecord(r, o), c)
}
