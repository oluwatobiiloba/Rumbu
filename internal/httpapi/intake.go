package httpapi

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/sniff"
	"github.com/oluwatobiiloba/rumbu/internal/token"
	"github.com/oluwatobiiloba/rumbu/internal/transfer"
)

// errTypeMismatch means a file's first bytes are not of its declared type.
var errTypeMismatch = errors.New("content does not match the declared type")

// intakeWrite is the write an intake upload makes: private, under a generated
// key, with the higher of the asked class and the rules' class.
func intakeWrite(ev access.Eval, class backend.Class) access.WriteRequest {
	return access.WriteRequest{
		Class: max(class, ev.Class.Value), Visibility: backend.Private, VisibilitySet: true, Generated: true,
	}
}

// typesAllowed reports whether the rules allow every type in types.
func typesAllowed(ev access.Eval, types []string) bool {
	for _, t := range types {
		if !ev.TypeAllowed(t) {
			return false
		}
	}
	return true
}

// uploadTokenBody is the request of mintUploadToken (spec schema
// UploadTokenRequest).
type uploadTokenBody struct {
	Prefix         *string  `json:"prefix"`
	Classification *string  `json:"classification"`
	MaxBytes       *int64   `json:"max_bytes"`
	Types          []string `json:"types"`
	TTLSeconds     *int64   `json:"ttl_seconds"`
	BoundMeta      string   `json:"bound_meta"`
	MaxUses        *int64   `json:"max_uses"`
}

// check runs step 8 of the check order, the parameters. It returns the class
// asked for, or a code and its detail.
func (b uploadTokenBody) check() (class backend.Class, code Code, detail string) {
	if b.MaxUses != nil {
		return 0, CodeRequiresIndex, "max_uses needs an index."
	}
	if b.Classification != nil {
		var ok bool
		if class, ok = backend.LookupClass(*b.Classification); !ok {
			return 0, CodeInvalidRequest, "classification is not a valid classification."
		}
	}
	if b.MaxBytes != nil && *b.MaxBytes < 1 {
		return 0, CodeInvalidRequest, "max_bytes must be at least 1."
	}
	if b.TTLSeconds != nil && *b.TTLSeconds < 1 {
		return 0, CodeInvalidRequest, "ttl_seconds must be at least 1."
	}
	if b.Types != nil && len(b.Types) == 0 {
		return 0, CodeInvalidRequest, "types must not be empty. Leave it out to allow what the rules allow."
	}
	for _, t := range b.Types {
		if !access.ValidType(t) {
			return 0, CodeInvalidRequest, "types must hold lowercase type/subtype or type/*, without parameters."
		}
	}
	if len(b.BoundMeta) > token.MaxBoundMeta {
		return 0, CodeBoundMetaTooLarge, "bound_meta is over 1,024 bytes."
	}
	return class, "", ""
}

// mintUploadToken is POST /v1/stores/{store}/upload-tokens. It issues intake
// tokens only (R37) and makes no backend call.
func (s *server) mintUploadToken(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepareStore(w, r, auth.ObjectsWrite)
	if !ok {
		return
	}
	var body uploadTokenBody
	if !decodeJSON(w, r, maxMintBody, &body) {
		return
	}
	if body.Prefix == nil {
		writeProblem(w, r, CodeInvalidRequest, "prefix is required.")
		return
	}
	// k stands for the keys the token will create: a prefix too long for one
	// is refused here, and the rules are the ones that match it.
	var k key.Key
	pre, err := key.ParsePrefix(*body.Prefix)
	if err == nil {
		k, err = key.Generated(pre, generatedID())
	}
	if err != nil {
		writeProblem(w, r, CodeInvalidKey, "The prefix is not valid.")
		return
	}
	// A record of a mint names the prefix: no key exists yet.
	record := func(event, outcome string) audit.Record {
		rec := s.objRecord(r, o, event, outcome, "")
		rec.KeyHMAC = pre.HMAC(o.store)
		return rec
	}
	deny := func(c Code, detail string) { s.deny(w, r, record("", ""), c, detail) }
	if k.IsReserved() {
		deny(CodeReservedPrefix, "The prefix is reserved.")
		return
	}
	if !o.p.AllowsPrefix(pre) {
		deny(CodePrefixNotAllowed, "The API key may not use this prefix.")
		return
	}
	class, code, detail := body.check()
	if code != "" {
		writeProblem(w, r, code, detail)
		return
	}

	ev := o.pol.Evaluate(k)
	var maxBytes, seconds int64
	if body.MaxBytes != nil {
		maxBytes = *body.MaxBytes
	}
	if body.TTLSeconds != nil {
		seconds = *body.TTLSeconds
	}
	switch {
	case class != backend.ClassUnset && class < ev.Class.Value:
		deny(CodeClassCannotBeLowered, "The prefix has a higher classification.")
		return
	case ev.MaxBytes.Set && maxBytes > ev.MaxBytes.Value:
		deny(CodePayloadTooLarge, "max_bytes is larger than this store's rules allow.")
		return
	case !typesAllowed(ev, body.Types):
		deny(CodeUnsupportedMediaType, "This store's rules do not allow one of the types.")
		return
	}

	meta, eff, err := o.pol.DecideWrite(k, nil, intakeWrite(ev, class))
	var tok string
	var expires time.Time
	var ttl time.Duration
	if err == nil {
		ttl, err = s.tokens.Caps.Grant(eff.Class, seconds, s.tokens.IntakeTTL, ev.SignedURLMaxTTL.Value)
	}
	if err == nil {
		tok, expires, err = s.tokens.Ring.MintUpload(token.Upload{
			ID: newV7(), Store: o.store, Mode: token.Intake, Prefix: pre, Class: meta.Class,
			MaxBytes: maxBytes, Types: body.Types, BoundMeta: body.BoundMeta,
		}, ttl)
	}
	if errors.Is(err, token.ErrTooLong) {
		writeProblem(w, r, CodeInvalidRequest, "The prefix, types and bound_meta together are too long for a token.")
		return
	}
	var out []byte
	if err == nil {
		out, err = json.Marshal(struct {
			Token     string `json:"token"`
			ExpiresAt string `json:"expires_at"`
		}{tok, expires.UTC().Format(time.RFC3339)})
	}
	if err != nil {
		s.fail(w, r, o, audit.EventTokenMint, err)
		return
	}
	rec := record(audit.EventTokenMint, audit.OutcomeAllow)
	rec.Class, rec.Visibility = eff.Class.String(), eff.Visibility.String()
	s.audit.Emit(rec)
	writeObjectInfo(w, http.StatusOK, out)
}

// declaredType returns the type of an intake upload in its standard form, with
// no parameter but charset. The sender is anonymous, so nothing else of what
// it wrote is stored.
func declaredType(v string) (string, error) {
	mt, params, err := mime.ParseMediaType(v)
	if err != nil && !errors.Is(err, mime.ErrInvalidMediaParameter) {
		return "", access.ErrTypeNotAllowed
	}
	if !strings.Contains(mt, "/") || strings.Contains(mt, "*") {
		return "", access.ErrTypeNotAllowed
	}
	if cs := params["charset"]; cs != "" {
		if full := mime.FormatMediaType(mt, map[string]string{"charset": cs}); full != "" {
			return full, nil
		}
	}
	return mt, nil
}

// intakeUpload is POST /v1/u/{token} for an intake token: write-only, private,
// under a key that Rumbu generates (ADR 0003). The file name, visibility and
// class a client sends are ignored, and the answer is a receipt that opens
// nothing. As on /v1/d, a token that no longer fits the current rules is
// refused, never trimmed; only the class may rise with them.
func (s *server) intakeUpload(w http.ResponseWriter, r *http.Request) {
	u, err := s.tokens.Ring.VerifyUpload(chi.URLParam(r, "token"))
	actor := audit.Actor{Type: actorIntakeToken, ID: u.ID}
	if u.Mode == token.Direct {
		actor.Type = actorUploadToken
		if err == nil {
			err = token.ErrInvalid // it has its own routes.
		}
	}
	if err != nil {
		s.refuseToken(w, r, s.recordAs(r, actor, "", "", "", ""), tokenCode(err))
		return
	}
	if !s.uploadLimiter.Allow(u.ID) {
		writeProblem(w, r, CodeRateLimited, "Too many uploads with this token. Retry shortly.")
		return
	}

	o := &objReq{actor: actor, store: u.Store, be: s.stores[u.Store], pol: s.policy(u.Store)}
	k, err := key.Generated(u.Prefix, generatedID())
	ev := o.pol.Evaluate(k)
	req := intakeWrite(ev, u.Class)
	fits := err == nil && o.be != nil && !k.IsReserved()
	if fits {
		_, eff, err := o.pol.DecideWrite(k, nil, req)
		fits = err == nil && s.tokens.Caps.Allows(eff.Class, u.Lifetime(), ev.SignedURLMaxTTL.Value) &&
			(!ev.MaxBytes.Set || u.MaxBytes <= ev.MaxBytes.Value) && typesAllowed(ev, u.Types)
	}
	if !fits {
		rec := s.objRecord(r, o, "", "", "")
		rec.KeyHMAC = u.Prefix.HMAC(u.Store) // no key exists yet.
		s.refuseToken(w, r, rec, CodeTokenInvalid)
		return
	}
	o.k = k
	setObject(r, o.store, k)

	res, err := s.storeIntake(w, r, o, u, req)
	if err != nil {
		s.fail(w, r, o, audit.EventIntakeUpload, err)
		return
	}
	o.objectID = res.Meta.ID
	rec := s.objRecord(r, o, audit.EventIntakeUpload, audit.OutcomeAllow, "")
	rec.Class, rec.Visibility = res.Class.String(), res.Visibility.String()
	s.audit.Emit(rec)
	s.objectCreated(r, o, res, slog.Bool("intake", true), slog.String("bound_meta", u.BoundMeta))

	out, err := json.Marshal(struct {
		ObjectID       string `json:"object_id"`
		SHA256         string `json:"sha256"`
		SizeBytes      int64  `json:"size_bytes"`
		Classification string `json:"classification"`
	}{res.Meta.ID, hex.EncodeToString(res.SHA256[:]), res.Info.Size, res.Class.String()})
	if err != nil {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return
	}
	writeObjectInfo(w, http.StatusCreated, out)
}

// storeIntake checks the file against the token and the rules and stores it.
func (s *server) storeIntake(w http.ResponseWriter, r *http.Request, o *objReq, u token.Upload, req access.WriteRequest) (transfer.PutResult, error) {
	_, body, sent, size, err := s.openUpload(w, r)
	if err != nil {
		return transfer.PutResult{}, err
	}
	contentType, err := declaredType(sent)
	if err != nil {
		return transfer.PutResult{}, err
	}
	if len(u.Types) > 0 && !access.TypeIn(u.Types, contentType) {
		return transfer.PutResult{}, access.ErrTypeNotAllowed
	}
	if err := o.pol.CheckContent(o.k, size, contentType); err != nil {
		return transfer.PutResult{}, err
	}
	return s.transfer.PutChecked(r.Context(), o.be, o.pol, o.k, body, size, contentType, req, http.NewResponseController(w), transfer.Checks{
		MaxBytes: u.MaxBytes,
		Head: func(head []byte) error {
			if !sniff.Agrees(contentType, head) {
				return errTypeMismatch
			}
			return nil
		},
	})
}

// objectCreated writes the object.created line, the only form of that event
// until webhooks exist (v0.4). It names the key by its HMAC.
func (s *server) objectCreated(r *http.Request, o *objReq, res transfer.PutResult, extra ...slog.Attr) {
	s.log.LogAttrs(r.Context(), slog.LevelInfo, "object.created", append([]slog.Attr{
		slog.String("request_id", requestIDFrom(r.Context())),
		slog.String("store", o.store),
		slog.String("key", key.Ref{Store: o.store, Key: o.k}.HMAC()),
		slog.String("object_id", res.Meta.ID),
		slog.String("class", res.Class.String()),
		slog.String("visibility", res.Visibility.String()),
		slog.Int64("size_bytes", res.Info.Size),
	}, extra...)...)
}
