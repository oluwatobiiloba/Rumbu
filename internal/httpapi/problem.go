package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"
)

// Code is a problem code from the ADR 0017 section 3 catalogue.
type Code string

// The 35 codes of the v0.1 catalogue (33 plus write_conflict, R159, and object_exists, R185). A code never changes status or meaning.
const (
	CodeInvalidKey              Code = "invalid_key"
	CodeReservedPrefix          Code = "reserved_prefix"
	CodeNotFound                Code = "not_found"
	CodeUnauthenticated         Code = "unauthenticated"
	CodeScopeMissing            Code = "scope_missing"
	CodePrefixNotAllowed        Code = "prefix_not_allowed"
	CodeCapabilityNotSupported  Code = "capability_not_supported"
	CodeRequiresIndex           Code = "requires_index"
	CodeSortRequiresIndex       Code = "sort_requires_index"
	CodePublicPiiNeedsOpaqueKey Code = "public_pii_needs_opaque_key"
	CodeSensitiveCannotBePublic Code = "sensitive_cannot_be_public"
	CodeClassCannotBeLowered    Code = "class_cannot_be_lowered"
	CodePreconditionFailed      Code = "precondition_failed"
	CodeRangeNotSatisfiable     Code = "range_not_satisfiable"
	CodePayloadTooLarge         Code = "payload_too_large"
	CodeUnsupportedMediaType    Code = "unsupported_media_type"
	CodeRateLimited             Code = "rate_limited"
	CodeBudgetExhausted         Code = "budget_exhausted"
	CodeBackendUnavailable      Code = "backend_unavailable"
	CodeTokenInvalid            Code = "token_invalid"
	CodeTokenExpired            Code = "token_expired"
	CodeTokenRevoked            Code = "token_revoked"
	CodeUploadMismatch          Code = "upload_mismatch"
	CodeCursorInvalid           Code = "cursor_invalid"
	CodeFormFieldAfterFile      Code = "form_field_after_file"
	CodeInternal                Code = "internal"
	CodeCopyConflict            Code = "copy_conflict"
	CodeClientTimeout           Code = "client_timeout"
	CodeMultipleFiles           Code = "multiple_files"
	CodeBoundMetaTooLarge       Code = "bound_meta_too_large"
	CodeVisibilityAboveCeiling  Code = "visibility_above_ceiling"
	CodePresignNotAllowed       Code = "presign_not_allowed"
	CodeInvalidRequest          Code = "invalid_request"
	CodeWriteConflict           Code = "write_conflict"
	CodeObjectExists            Code = "object_exists"
)

// catalogue maps every code to its HTTP status and fixed title. A code that
// the spec lists with two statuses (requires_index) carries its first.
var catalogue = map[Code]struct {
	Status int
	Title  string
}{
	CodeInvalidKey:              {400, "Invalid key"},
	CodeReservedPrefix:          {403, "Reserved prefix"},
	CodeNotFound:                {404, "Not found"},
	CodeUnauthenticated:         {401, "Unauthenticated"},
	CodeScopeMissing:            {403, "Scope missing"},
	CodePrefixNotAllowed:        {403, "Prefix not allowed"},
	CodeCapabilityNotSupported:  {501, "Capability not supported"},
	CodeRequiresIndex:           {400, "Requires an index"},
	CodeSortRequiresIndex:       {400, "Sorting requires an index"},
	CodePublicPiiNeedsOpaqueKey: {409, "Public PII needs an opaque key"},
	CodeSensitiveCannotBePublic: {409, "Sensitive objects cannot be public"},
	CodeClassCannotBeLowered:    {409, "Class cannot be lowered"},
	CodePreconditionFailed:      {412, "Precondition failed"},
	CodeRangeNotSatisfiable:     {416, "Range not satisfiable"},
	CodePayloadTooLarge:         {413, "Payload too large"},
	CodeUnsupportedMediaType:    {415, "Unsupported media type"},
	CodeRateLimited:             {429, "Too many requests"},
	CodeBudgetExhausted:         {503, "Upload buffer budget exhausted"},
	CodeBackendUnavailable:      {503, "Backend unavailable"},
	CodeTokenInvalid:            {401, "Invalid token"},
	CodeTokenExpired:            {401, "Token expired"},
	CodeTokenRevoked:            {401, "Token revoked"},
	CodeUploadMismatch:          {422, "Upload does not match its token"},
	CodeCursorInvalid:           {400, "Invalid cursor"},
	CodeFormFieldAfterFile:      {400, "Form field after file"},
	CodeInternal:                {500, "Internal error"},
	CodeCopyConflict:            {409, "Copy conflict"},
	CodeClientTimeout:           {408, "Client too slow"},
	CodeMultipleFiles:           {400, "Multiple files"},
	CodeBoundMetaTooLarge:       {400, "Bound metadata too large"},
	CodeVisibilityAboveCeiling:  {409, "Visibility above ceiling"},
	CodePresignNotAllowed:       {409, "Presign not allowed"},
	CodeInvalidRequest:          {400, "Invalid request"},
	CodeWriteConflict:           {409, "Write conflict"},
	CodeObjectExists:            {409, "Object already exists"},
}

// problem is the wire body (ADR 0017 section 2). Field order is member order;
// instance is never sent.
type problem struct {
	Type      string `json:"type"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Code      Code   `json:"code"`
	Detail    string `json:"detail"`
	RequestID string `json:"request_id"`
}

// writeProblem answers with an application/problem+json body for c. detail
// must not contain a raw key, filename, query string, token or secret.
func writeProblem(w http.ResponseWriter, r *http.Request, c Code, detail string) {
	e, ok := catalogue[c]
	if !ok {
		c, e = CodeInternal, catalogue[CodeInternal]
		detail = "An internal error occurred."
	}
	writeProblemStatus(w, r, c, e.Status, detail)
}

// writeProblemStatus is writeProblem for a code the catalogue lists with two
// statuses: requires_index is a 400 for a listing and a 501 for a copy or
// flip over 5 GB. status must be one the spec lists for the code.
func writeProblemStatus(w http.ResponseWriter, r *http.Request, c Code, status int, detail string) {
	e, ok := catalogue[c]
	if !ok {
		c, e, status = CodeInternal, catalogue[CodeInternal], http.StatusInternalServerError
		detail = "An internal error occurred."
	}
	body, err := json.Marshal(problem{
		Type:      "urn:rumbufs:problem:" + string(c),
		Title:     e.Title,
		Status:    status,
		Code:      c,
		Detail:    detail,
		RequestID: requestIDFrom(r.Context()),
	})
	if err != nil {
		body = []byte(`{}`) // problem holds only strings and an int; Marshal cannot fail.
	}
	h := w.Header()
	h.Set("Content-Type", "application/problem+json")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	if c == CodeBudgetExhausted || c == CodeRateLimited {
		h.Set("Retry-After", "1")
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
