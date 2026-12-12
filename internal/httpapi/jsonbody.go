package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

// decodeJSON reads one JSON document of at most limit bytes into dst. It
// answers 415 for another media type, 413 for a body over the limit and 400
// for anything malformed (an unknown member, a wrong type, trailing content),
// and then returns false. A charset parameter is accepted.
func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		writeProblem(w, r, CodeUnsupportedMediaType, "The request body must be application/json.")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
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
	writeProblem(w, r, CodeInvalidRequest, "The request body is not valid JSON for this operation.")
	return false
}
