// Package audit writes zero-PII audit records as one JSON line each (ADR 0016).
package audit

// Events (closed set; ADR 0016 section 4).
const (
	EventObjectRead   = "object.read"
	EventObjectWrite  = "object.write"
	EventObjectDelete = "object.delete"
	EventObjectCopy   = "object.copy"
	EventObjectMove   = "object.move"
	EventAccessChange = "access.change"
	EventURLMint      = "url.mint"
	EventURLRedeem    = "url.redeem"
	EventTokenMint    = "token.mint"
	EventIntakeUpload = "intake.upload"
	EventUploadAbort  = "upload.abort"
	EventAuthFail     = "auth.fail"
	EventPolicyDeny   = "policy.deny"
	EventConfigLoad   = "config.load"
)

// Outcomes.
const (
	OutcomeAllow = "allow"
	OutcomeDeny  = "deny"
	OutcomeError = "error"
)

// Actor identifies who caused an event.
type Actor struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

// Record is one audit record. Field order is the JSON order (ADR 0016).
// V, TS and Replica are set by Logger.Emit.
type Record struct {
	V          int    `json:"v"`
	TS         string `json:"ts"`
	Event      string `json:"event"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason,omitempty"`
	Actor      Actor  `json:"actor"`
	Store      string `json:"store,omitempty"`
	ObjectID   string `json:"object_id,omitempty"`
	KeyHMAC    string `json:"key_hmac,omitempty"`
	Class      string `json:"class,omitempty"`
	Visibility string `json:"visibility,omitempty"`
	RequestID  string `json:"request_id,omitempty"`
	Replica    string `json:"replica"`
	ClientIP   string `json:"client_ip,omitempty"`
	// TokenID is the actor id that every use of a minted link or token has.
	TokenID string `json:"token_id,omitempty"`
}
