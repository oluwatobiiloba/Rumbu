package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"
)

// decodeJSON reads one JSON document of at most limit bytes into dst. It
// answers 415 for another media type, 413 for a body over the limit, 408 for
// one that takes longer than jsonBodyWait and 400 for anything malformed (an
// unknown member, a wrong type, trailing content), and then returns false. A
// charset parameter is accepted.
func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		writeProblem(w, r, CodeUnsupportedMediaType, "The request body must be application/json.")
		return false
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(jsonBodyWait))
	// A limit that passes after the body would cancel the request (see boundBody).
	defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
	body := &trackReader{r: http.MaxBytesReader(w, r.Body, limit)}
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	err = dec.Decode(dst)
	if err == nil {
		// Exactly one document: anything after it, even a second one, is wrong.
		if _, err = dec.Token(); err == nil {
			err = errors.New("trailing content")
		} else if errors.Is(err, io.EOF) {
			return true
		}
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writeProblem(w, r, CodePayloadTooLarge, "The request body is too large.")
		return false
	}
	// The connection's own error, because the decoder reports a document that is
	// cut short but complete on the wire the way net/http reports a lost client.
	if body.err != nil {
		writeBrokenBody(w, r, body.err)
		return false
	}
	writeProblem(w, r, CodeInvalidRequest, "The request body is not valid JSON for this operation.")
	return false
}
