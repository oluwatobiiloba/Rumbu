package httpapi

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/token"
	"github.com/oluwatobiiloba/rumbufs/internal/transfer"
)

// presignPutBody is the request of presignPut (spec schema PresignPutRequest).
type presignPutBody struct {
	Key            string  `json:"key"`
	ContentType    string  `json:"content_type"`
	Size           *int64  `json:"size"`
	Visibility     *string `json:"visibility"`
	Classification *string `json:"classification"`
	TTLSeconds     *int64  `json:"ttl_seconds"`
	BoundMeta      string  `json:"bound_meta"`
}

// directRequest is what the caller of a direct upload asked for.
type directRequest struct {
	write       access.WriteRequest
	contentType string
	size        int64 // -1 when not declared.
	seconds     int64 // 0 when not asked for.
	boundMeta   string
	// Limits the caller sets on its own token; zero when it sets none.
	maxBytes int64
	types    []string
}

// check runs step 8 of the check order, the parameters. It returns the
// request, or a code and its detail.
func (b presignPutBody) check() (d directRequest, code Code, detail string) {
	d = directRequest{size: -1, boundMeta: b.BoundMeta}
	var ok bool
	if b.Visibility != nil {
		if d.write.Visibility, ok = backend.LookupVisibility(*b.Visibility); !ok {
			return d, CodeInvalidRequest, "visibility is not a valid visibility."
		}
		d.write.VisibilitySet = true
	}
	if b.Classification != nil {
		if d.write.Class, ok = backend.LookupClass(*b.Classification); !ok {
			return d, CodeInvalidRequest, "classification is not a valid classification."
		}
	}
	if d.contentType, ok = standardType(b.ContentType); !ok {
		return d, CodeInvalidRequest, "content_type is not a valid media type."
	}
	if b.Size != nil {
		if d.size = *b.Size; d.size < 0 {
			return d, CodeInvalidRequest, "size must not be negative."
		}
	}
	if b.TTLSeconds != nil {
		if d.seconds = *b.TTLSeconds; d.seconds < 1 {
			return d, CodeInvalidRequest, "ttl_seconds must be at least 1."
		}
	}
	if len(b.BoundMeta) > token.MaxBoundMeta {
		return d, CodeBoundMetaTooLarge, "bound_meta is over 1,024 bytes."
	}
	return d, "", ""
}

// standardType returns a media type in its standard form, which is the form
// the client must send and the store keeps. No type is the default type.
func standardType(v string) (string, bool) {
	if v == "" {
		return backend.DefaultContentType, true
	}
	mt, params, err := mime.ParseMediaType(v)
	if err != nil || !strings.Contains(mt, "/") || strings.Contains(mt, "*") {
		return "", false
	}
	out := mime.FormatMediaType(mt, params)
	return out, out != ""
}

// directGrant is what the rules allow a direct upload.
type directGrant struct {
	// stamp is what the upload carries: always private, whatever was asked.
	stamp backend.Meta
	// eff is the access state after complete.
	eff access.Effective
	// tokenID is the jti of the upload token.
	tokenID string
	// ttl is the lifetime of the token and of the provider URL.
	ttl time.Duration
	// maxBytes and types go into the token.
	maxBytes int64
	types    []string
}

// grantDirect runs step 8a, the rules and the class, from config alone. The
// key is new, so visibility and class are decided as for a proxy PUT of a new
// key. most is the largest file this kind of upload stores, and tooLarge says
// so to the client. It answers the refusal itself.
func (s *server) grantDirect(w http.ResponseWriter, r *http.Request, o *objReq, d directRequest, most int64, tooLarge string) (directGrant, bool) {
	ev := o.pol.Evaluate(o.k)
	var g directGrant
	err := o.pol.CheckWriteRequest(o.k, d.write, o.p.Has(auth.AccessWrite))
	if err == nil {
		g.stamp, g.eff, err = o.pol.DecideWrite(o.k, nil, d.write)
	}
	// Until complete the object is private, which can mean a higher derived
	// class than it will have once public. That class decides.
	g.stamp.Visibility = backend.Private
	until := o.pol.Effective(o.k, g.stamp).Class
	if err == nil {
		err = o.pol.CheckPresign(o.k, until, true)
	}
	if err == nil {
		err = o.pol.CheckContent(o.k, d.size, d.contentType)
	}
	if err == nil {
		g.ttl, err = s.tokens.Caps.Grant(until, d.seconds, token.DefaultTTL, ev.SignedURLMaxTTL.Value)
	}
	if err != nil {
		s.fail(w, r, o, audit.EventTokenMint, err)
		return directGrant{}, false
	}
	deny := func(c Code, detail string) { s.deny(w, r, s.objRecord(r, o, "", "", ""), c, detail) }
	switch {
	case ev.MaxBytes.Set && d.maxBytes > ev.MaxBytes.Value:
		deny(CodePayloadTooLarge, "max_bytes is larger than this store's rules allow.")
		return directGrant{}, false
	case !typesAllowed(ev, d.types):
		deny(CodeUnsupportedMediaType, "This store's rules do not allow one of the types.")
		return directGrant{}, false
	case d.size > most:
		s.refuseMint(w, r, o, CodePayloadTooLarge, tooLarge)
		return directGrant{}, false
	}
	g.maxBytes = most
	if ev.MaxBytes.Set {
		g.maxBytes = min(g.maxBytes, ev.MaxBytes.Value)
	}
	if d.maxBytes > 0 {
		g.maxBytes = min(g.maxBytes, d.maxBytes)
	}
	if d.types != nil || len(ev.AllowedTypes) > 0 {
		// Where types are limited, complete also looks at the bytes (U4). The
		// token names the one type that is signed into the upload, so complete
		// can tell a type that was changed later.
		mt, _, _ := strings.Cut(d.contentType, ";")
		g.types = []string{mt}
	}
	return g, true
}

// refuseMint answers a mint that was permitted but cannot be done.
func (s *server) refuseMint(w http.ResponseWriter, r *http.Request, o *objReq, c Code, detail string) {
	s.audit.Emit(s.objRecord(r, o, audit.EventTokenMint, audit.OutcomeError, string(c)))
	writeProblem(w, r, c, detail)
}

// newDirectObject checks that the store can do what g needs and that the key is
// free, and names the object. It answers the refusal itself.
func (s *server) newDirectObject(w http.ResponseWriter, r *http.Request, o *objReq, g *directGrant) bool {
	caps := []string{"Presign"}
	if g.eff.Visibility == backend.Public {
		// Complete publishes with a copy, and only a conditional one is sure
		// to publish the file that was checked.
		caps = append(caps, "ServerSideCopy", "CopyReplaceMetadata", "ConditionalCopy")
	}
	for _, c := range caps {
		if !s.requireCap(w, r, o, c, audit.EventTokenMint) {
			return false
		}
	}
	switch _, err := s.transfer.Head(r.Context(), o.be, o.k, backend.Conditions{}); {
	case err == nil:
		s.refuseMint(w, r, o, CodeObjectExists, "An object with this key exists. A direct upload needs a new key.")
		return false
	case !errors.Is(err, backend.ErrNotFound):
		s.fail(w, r, o, audit.EventTokenMint, err)
		return false
	}
	g.stamp.ID, g.tokenID = newV7(), newV7()
	o.objectID = g.stamp.ID
	return true
}

// mintDirect mints the token of a direct upload. uploadID is empty for a
// single PUT.
func (s *server) mintDirect(o *objReq, d directRequest, g directGrant, uploadID string) (string, time.Time, error) {
	return s.tokens.Ring.MintUpload(token.Upload{
		ID: g.tokenID, Store: o.store, Mode: token.Direct, Key: o.k, Class: g.stamp.Class, Visibility: g.eff.Visibility,
		MaxBytes: g.maxBytes, Types: g.types, BoundMeta: d.boundMeta,
		Size: max(d.size, 0), SizeSet: d.size >= 0, UploadID: uploadID, ObjectID: g.stamp.ID,
	}, g.ttl)
}

// failMint answers a direct mint that failed once it was granted.
func (s *server) failMint(w http.ResponseWriter, r *http.Request, o *objReq, err error) {
	if errors.Is(err, token.ErrTooLong) {
		writeProblem(w, r, CodeInvalidRequest, "The key, types and bound_meta together are too long for a token.")
		return
	}
	s.fail(w, r, o, audit.EventTokenMint, err)
}

// auditDirectMint records a mint, with the access state after complete.
func (s *server) auditDirectMint(r *http.Request, o *objReq, g directGrant) {
	rec := s.objRecord(r, o, audit.EventTokenMint, audit.OutcomeAllow, "")
	rec.Class, rec.Visibility, rec.TokenID = g.eff.Class.String(), g.eff.Visibility.String(), g.tokenID
	s.audit.Emit(rec)
}

// presignPut is POST /v1/stores/{store}/presign/put: a provider URL for one
// new object, with its access names signed in, and the token that finishes it.
func (s *server) presignPut(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepareStore(w, r, auth.ObjectsWrite)
	if !ok {
		return
	}
	var body presignPutBody
	if !decodeJSON(w, r, maxMintBody, &body) || !s.bodyKey(w, r, o, body.Key) {
		return
	}
	d, code, detail := body.check()
	if code != "" {
		writeProblem(w, r, code, detail)
		return
	}
	g, ok := s.grantDirect(w, r, o, d, transfer.MaxDirectPut, "One presigned PUT stores at most 5 GiB.")
	if !ok {
		return
	}
	if c := o.be.Capabilities(); c.Presign && !c.ConditionalPut && !s.reusableUploads[o.store] {
		// Nothing would stop a second PUT through the same URL, and it replaces
		// whatever is at the key by then (U13). The part URLs of a multipart
		// upload end with the upload.
		s.refuseMint(w, r, o, CodeCapabilityNotSupported, "On this store one URL could be used for more than one upload. Start a multipart upload instead; one part is enough.")
		return
	}
	if !s.newDirectObject(w, r, o, &g) {
		return
	}
	var tok string
	var expires time.Time
	put, err := o.be.PresignPut(r.Context(), o.k, backend.PutOptions{
		ContentType: d.contentType, Metadata: g.stamp.Encode(),
		Cond: backend.WriteCondition{IfNoneMatch: o.be.Capabilities().ConditionalPut},
	}, g.ttl)
	if err == nil {
		tok, expires, err = s.mintDirect(o, d, g, "")
	}
	var out []byte
	if err == nil {
		out, err = json.Marshal(struct {
			URL         string            `json:"url"`
			Method      string            `json:"method"`
			Headers     map[string]string `json:"headers"`
			UploadToken string            `json:"upload_token"`
			ExpiresAt   string            `json:"expires_at"`
		}{put.URL, put.Method, put.Headers, tok, expires.UTC().Format(time.RFC3339)})
	}
	if err != nil {
		s.failMint(w, r, o, err)
		return
	}
	s.auditDirectMint(r, o, g)
	writeObjectInfo(w, http.StatusOK, out)
}

// presignGetBody is the request of presignGet (spec schema PresignGetRequest).
type presignGetBody struct {
	Key        string `json:"key"`
	TTLSeconds *int64 `json:"ttl_seconds"`
}

// presignGet is POST /v1/stores/{store}/presign/get: a provider URL that reads
// one object of class none. The store answers it, so the response headers that
// RumbuFS would send are signed in.
func (s *server) presignGet(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepareStore(w, r, auth.ObjectsRead)
	if !ok {
		return
	}
	var body presignGetBody
	if !decodeJSON(w, r, maxMintBody, &body) || !s.bodyKey(w, r, o, body.Key) {
		return
	}
	var seconds int64
	if body.TTLSeconds != nil {
		if seconds = *body.TTLSeconds; seconds < 1 {
			writeProblem(w, r, CodeInvalidRequest, "ttl_seconds must be at least 1.")
			return
		}
	}
	// The object has at least the rules' class, so some are refused unread.
	ev := o.pol.Evaluate(o.k)
	if err := o.pol.CheckPresign(o.k, max(ev.Class.Value, backend.ClassNone), false); err != nil {
		s.fail(w, r, o, audit.EventURLMint, err)
		return
	}
	if !s.requireCap(w, r, o, "Presign", audit.EventURLMint) {
		return
	}

	info, err := s.transfer.Head(r.Context(), o.be, o.k, backend.Conditions{})
	if err != nil {
		s.fail(w, r, o, audit.EventURLMint, err)
		return
	}
	meta := backend.DecodeMeta(info.Metadata)
	eff := o.pol.Effective(o.k, meta)
	o.objectID, o.seen = meta.ID, eff
	var ttl time.Duration
	if err = o.pol.CheckPresign(o.k, eff.Class, false); err == nil {
		ttl, err = s.tokens.Caps.Grant(eff.Class, seconds, token.DefaultTTL, ev.SignedURLMaxTTL.Value)
	}
	expires := time.Now().Add(ttl) // read before signing, so it is never later than the URL's own.
	var get backend.PresignedRequest
	if err == nil {
		var opts backend.PresignGetOptions
		opts.ContentDisposition, opts.CacheControl = access.ServeHeaders(eff.Class, info.ContentType, meta.Filename)
		get, err = o.be.PresignGet(r.Context(), o.k, opts, ttl)
	}
	var out []byte
	if err == nil {
		out, err = json.Marshal(struct {
			URL       string `json:"url"`
			ExpiresAt string `json:"expires_at"`
		}{get.URL, expires.UTC().Format(time.RFC3339)})
	}
	if err != nil {
		s.fail(w, r, o, audit.EventURLMint, err)
		return
	}
	rec := s.objRecord(r, o, audit.EventURLMint, audit.OutcomeAllow, "")
	rec.Class, rec.Visibility = eff.Class.String(), eff.Visibility.String()
	s.audit.Emit(rec)
	writeObjectInfo(w, http.StatusOK, out)
}
