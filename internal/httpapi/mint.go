package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/token"
)

// maxMintBody is the JSON limit of the mints.
const maxMintBody = 16 << 10

// bodyKey runs steps 5 to 7 of the check order for a key that a JSON body
// names: grammar, reserved prefix and credential prefix. It answers the
// failure itself and sets o.k.
func (s *server) bodyKey(w http.ResponseWriter, r *http.Request, o *objReq, raw string) bool {
	k, err := key.Parse(raw)
	if err != nil || k.IsFolderMarker() {
		writeProblem(w, r, CodeInvalidKey, "The object key is not valid.")
		return false
	}
	setObject(r, o.store, k)
	o.k = k
	if k.IsReserved() {
		s.deny(w, r, s.objRecord(r, o, "", "", ""), CodeReservedPrefix, "The key is in a reserved prefix.")
		return false
	}
	if !o.p.AllowsKey(k) {
		s.deny(w, r, s.objRecord(r, o, "", "", ""), CodePrefixNotAllowed, "The API key may not use this key.")
		return false
	}
	return true
}

// downloadURLBody is the request of mintDownloadUrl (spec schema
// DownloadUrlRequest).
type downloadURLBody struct {
	Key          string `json:"key"`
	TTLSeconds   *int64 `json:"ttl_seconds"`
	MaxDownloads *int64 `json:"max_downloads"`
	Disposition  string `json:"disposition"`
}

// mintDownloadURL is POST /v1/stores/{store}/download-urls. The URL it returns
// is a path on this server, never a provider URL (R189).
func (s *server) mintDownloadURL(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepareStore(w, r, auth.ObjectsRead)
	if !ok {
		return
	}
	var body downloadURLBody
	if !decodeJSON(w, r, maxMintBody, &body) || !s.bodyKey(w, r, o, body.Key) {
		return
	}
	var seconds int64
	if body.TTLSeconds != nil {
		seconds = *body.TTLSeconds
	}
	switch {
	case body.MaxDownloads != nil:
		writeProblem(w, r, CodeRequiresIndex, "max_downloads needs an index.")
		return
	case body.TTLSeconds != nil && seconds < 1:
		writeProblem(w, r, CodeInvalidRequest, "ttl_seconds must be at least 1.")
		return
	case body.Disposition != "" && body.Disposition != "attachment" && body.Disposition != "inline":
		writeProblem(w, r, CodeInvalidRequest, "disposition must be attachment or inline.")
		return
	}

	info, err := s.transfer.Head(r.Context(), o.be, o.k, backend.Conditions{})
	if err != nil {
		s.fail(w, r, o, audit.EventURLMint, err)
		return
	}
	meta := backend.DecodeMeta(info.Metadata)
	eff := o.pol.Effective(o.k, meta)
	o.objectID = meta.ID
	var tok string
	var expires time.Time
	ttl, err := s.tokens.Caps.Grant(eff.Class, seconds, token.DefaultTTL, o.pol.Evaluate(o.k).SignedURLMaxTTL.Value)
	if err == nil {
		tok, expires, err = s.tokens.Ring.MintDownload(token.Download{
			Store: o.store, Key: o.k, Class: eff.Class, Inline: body.Disposition == "inline",
		}, ttl)
	}
	if errors.Is(err, token.ErrTooLong) {
		writeProblem(w, r, CodeInvalidRequest, "The object key is too long for a signed URL.")
		return
	}
	var out []byte
	if err == nil {
		out, err = json.Marshal(struct {
			URL       string `json:"url"`
			ExpiresAt string `json:"expires_at"`
		}{"/v1/d/" + tok, expires.UTC().Format(time.RFC3339)})
	}
	if err != nil {
		s.fail(w, r, o, audit.EventURLMint, err)
		return
	}
	rec := s.objRecord(r, o, audit.EventURLMint, audit.OutcomeAllow, "")
	rec.Class, rec.Visibility, rec.TokenID = eff.Class.String(), eff.Visibility.String(), downloadID(tok)
	s.audit.Emit(rec)
	writeObjectInfo(w, http.StatusOK, out)
}
