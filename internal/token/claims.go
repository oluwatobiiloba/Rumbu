package token

import (
	"bytes"
	"encoding/json"
	"io"
	"time"
	"unicode/utf8"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// MaxBoundMeta is the longest bound_meta, in bytes (ADR 0012 section 4).
const MaxBoundMeta = 1024

const (
	dispAttachment = "attachment"
	dispInline     = "inline"
	modeDirect     = "direct"
	modeIntake     = "intake"
)

// Mode says what an upload token is for. The zero value is no mode.
type Mode uint8

// Mode values.
const (
	// Direct uploads go to the store through presigned requests and land on
	// the key the token names.
	Direct Mode = iota + 1
	// Intake uploads go through RumbuFS, write-only, to a generated key.
	Intake
)

// Download is what a download token says.
type Download struct {
	Store string
	Key   key.Key
	// Class is the object's effective class at mint; never ClassUnset.
	Class backend.Class
	// Inline asks for inline display where RumbuFS allows it.
	Inline bool
	// Issued and Expires are set by MintDownload.
	Issued, Expires time.Time
}

// Lifetime is how long the token was minted for.
func (d Download) Lifetime() time.Duration { return d.Expires.Sub(d.Issued) }

// Upload is what an upload token says.
type Upload struct {
	// ID is the token ID (jti). Audit records and rate limits use it.
	ID    string
	Store string
	Mode  Mode
	// Prefix is where an Intake upload lands; Key is where a Direct one does.
	Prefix key.Prefix
	Key    key.Key
	// Class is the class to stamp. ClassUnset means none is stamped and the
	// class is derived.
	Class backend.Class
	// Visibility is applied when a Direct upload completes. Intake is always
	// Private.
	Visibility backend.Visibility
	// MaxBytes is the size limit; 0 means the token sets none.
	MaxBytes int64
	// Types are the allowed media types; empty means the token sets none.
	Types     []string
	BoundMeta string
	// Size is the size declared at mint, when SizeSet.
	Size    int64
	SizeSet bool
	// UploadID names a multipart upload in the store.
	UploadID string
	// ObjectID is the rumbufs-id stamped on a Direct upload.
	ObjectID string
	// Issued and Expires are set by MintUpload.
	Issued, Expires time.Time
}

// Lifetime is how long the token was minted for.
func (u Upload) Lifetime() time.Duration { return u.Expires.Sub(u.Issued) }

type downloadClaims struct {
	Store   string    `json:"store"`
	Key     string    `json:"key"`
	Class   string    `json:"cls"`
	Disp    string    `json:"disp"`
	Issued  time.Time `json:"iat"`
	Expires time.Time `json:"exp"`
}

// uploadClaims uses pointers where a missing claim differs from an empty one.
type uploadClaims struct {
	ID         string    `json:"jti"`
	Store      string    `json:"store"`
	Mode       string    `json:"mode"`
	Prefix     *string   `json:"prefix,omitempty"`
	Key        *string   `json:"key,omitempty"`
	Class      *string   `json:"cls,omitempty"`
	Visibility *string   `json:"vis,omitempty"`
	MaxBytes   *int64    `json:"max_bytes,omitempty"`
	Types      []string  `json:"types,omitempty"`
	BoundMeta  string    `json:"bound_meta,omitempty"`
	Size       *int64    `json:"size,omitempty"`
	UploadID   string    `json:"upload_id,omitempty"`
	ObjectID   string    `json:"oid,omitempty"`
	Issued     time.Time `json:"iat"`
	Expires    time.Time `json:"exp"`
}

// decode reads claims strictly. A claim this version does not know may be a
// restriction a newer replica added, so it is refused rather than ignored.
func decode(data []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return invalid("claims do not decode")
	}
	if _, err := d.Token(); err != io.EOF { //nolint:errorlint // the decoder returns io.EOF itself.
		return invalid("claims do not decode")
	}
	return nil
}

func encode(claims any) ([]byte, error) {
	b, err := json.Marshal(claims)
	if err != nil {
		return nil, invalid("claims do not encode")
	}
	return b, nil
}

func checkTimes(issued, expires time.Time) error {
	if issued.IsZero() || !expires.After(issued) {
		return invalid("bad lifetime")
	}
	return nil
}

func (d Download) check() error {
	switch {
	case d.Store == "":
		return invalid("no store")
	case d.Key == key.Key{}:
		return invalid("no key")
	case d.Class < backend.ClassNone || d.Class > backend.ClassSensitive:
		return invalid("no class")
	}
	return checkTimes(d.Issued, d.Expires)
}

func (u Upload) check() error {
	switch {
	case u.ID == "":
		return invalid("no token ID")
	case u.Store == "":
		return invalid("no store")
	case u.Class > backend.ClassSensitive:
		return invalid("bad class")
	case u.MaxBytes < 0 || u.Size < 0 || (!u.SizeSet && u.Size != 0):
		return invalid("bad size")
	case len(u.BoundMeta) > MaxBoundMeta || !utf8.ValidString(u.BoundMeta):
		return invalid("bad bound_meta")
	}
	switch u.Mode {
	case Direct:
		if (u.Key == key.Key{}) || !u.Prefix.IsEmpty() || u.ObjectID == "" {
			return invalid("claims do not fit the mode")
		}
	case Intake:
		if (u.Key != key.Key{}) || u.Visibility != backend.Private || u.UploadID != "" || u.ObjectID != "" || u.SizeSet {
			return invalid("claims do not fit the mode")
		}
	default:
		return invalid("no mode")
	}
	return checkTimes(u.Issued, u.Expires)
}

// MintDownload returns a token for d that lives for ttl, and when it expires.
func (r *Ring) MintDownload(d Download, ttl time.Duration) (string, time.Time, error) {
	var err error
	if d.Issued, d.Expires, err = r.lifetime(ttl); err != nil {
		return "", time.Time{}, err
	}
	if err := d.check(); err != nil {
		return "", time.Time{}, err
	}
	c := downloadClaims{
		Store: d.Store, Key: d.Key.Raw(), Class: d.Class.String(), Disp: dispAttachment,
		Issued: d.Issued, Expires: d.Expires,
	}
	if d.Inline {
		c.Disp = dispInline
	}
	b, err := encode(c)
	if err != nil {
		return "", time.Time{}, err
	}
	s, err := r.seal(b, purposeDownload)
	if err != nil {
		return "", time.Time{}, err
	}
	return s, d.Expires, nil
}

// VerifyDownload returns what a download token says.
func (r *Ring) VerifyDownload(s string) (Download, error) {
	b, err := r.open(s, purposeDownload)
	if err != nil {
		return Download{}, err
	}
	var c downloadClaims
	if err := decode(b, &c); err != nil {
		return Download{}, err
	}
	k, err := key.Parse(c.Key)
	if err != nil {
		return Download{}, invalid("bad key")
	}
	cls, ok := backend.LookupClass(c.Class)
	if !ok {
		return Download{}, invalid("bad class")
	}
	if c.Disp != dispInline && c.Disp != dispAttachment {
		return Download{}, invalid("bad disposition")
	}
	d := Download{Store: c.Store, Key: k, Class: cls, Inline: c.Disp == dispInline, Issued: c.Issued, Expires: c.Expires}
	if err := d.check(); err != nil {
		return Download{}, err
	}
	if r.expired(d.Expires) {
		return Download{}, ErrExpired
	}
	return d, nil
}

// MintUpload returns a token for u that lives for ttl, and when it expires.
func (r *Ring) MintUpload(u Upload, ttl time.Duration) (string, time.Time, error) {
	var err error
	if u.Issued, u.Expires, err = r.lifetime(ttl); err != nil {
		return "", time.Time{}, err
	}
	if err := u.check(); err != nil {
		return "", time.Time{}, err
	}
	c := uploadClaims{
		ID: u.ID, Store: u.Store, Types: u.Types, BoundMeta: u.BoundMeta,
		UploadID: u.UploadID, ObjectID: u.ObjectID, Issued: u.Issued, Expires: u.Expires,
	}
	if u.Mode == Direct {
		k, v := u.Key.Raw(), u.Visibility.String()
		c.Mode, c.Key, c.Visibility = modeDirect, &k, &v
	} else {
		p := u.Prefix.Raw()
		c.Mode, c.Prefix = modeIntake, &p
	}
	if u.Class != backend.ClassUnset {
		s := u.Class.String()
		c.Class = &s
	}
	if u.MaxBytes > 0 {
		c.MaxBytes = &u.MaxBytes
	}
	if u.SizeSet {
		c.Size = &u.Size
	}
	b, err := encode(c)
	if err != nil {
		return "", time.Time{}, err
	}
	s, err := r.seal(b, purposeUpload)
	if err != nil {
		return "", time.Time{}, err
	}
	return s, u.Expires, nil
}

// VerifyUpload returns what an upload token says. With ErrExpired it still
// returns the ID and the mode, which name the token in the audit log.
func (r *Ring) VerifyUpload(s string) (Upload, error) {
	b, err := r.open(s, purposeUpload)
	if err != nil {
		return Upload{}, err
	}
	var c uploadClaims
	if err := decode(b, &c); err != nil {
		return Upload{}, err
	}
	u, err := c.upload()
	if err != nil {
		return Upload{}, err
	}
	if err := u.check(); err != nil {
		return Upload{}, err
	}
	if r.expired(u.Expires) {
		return Upload{ID: u.ID, Mode: u.Mode}, ErrExpired
	}
	return u, nil
}

// upload converts the claims. A claim that belongs to the other mode, or is
// missing from its own, is refused.
func (c uploadClaims) upload() (Upload, error) {
	u := Upload{
		ID: c.ID, Store: c.Store, Types: c.Types, BoundMeta: c.BoundMeta,
		UploadID: c.UploadID, ObjectID: c.ObjectID, Issued: c.Issued, Expires: c.Expires,
	}
	var err error
	switch c.Mode {
	case modeDirect:
		if c.Key == nil || c.Prefix != nil || c.Visibility == nil {
			return Upload{}, invalid("claims do not fit the mode")
		}
		u.Mode = Direct
		if u.Key, err = key.Parse(*c.Key); err != nil {
			return Upload{}, invalid("bad key")
		}
		var ok bool
		if u.Visibility, ok = backend.LookupVisibility(*c.Visibility); !ok {
			return Upload{}, invalid("bad visibility")
		}
	case modeIntake:
		if c.Prefix == nil || c.Key != nil || c.Visibility != nil {
			return Upload{}, invalid("claims do not fit the mode")
		}
		u.Mode = Intake
		if u.Prefix, err = key.ParsePrefix(*c.Prefix); err != nil {
			return Upload{}, invalid("bad prefix")
		}
	default:
		return Upload{}, invalid("bad mode")
	}
	if c.Class != nil {
		var ok bool
		if u.Class, ok = backend.LookupClass(*c.Class); !ok {
			return Upload{}, invalid("bad class")
		}
	}
	if c.MaxBytes != nil {
		if *c.MaxBytes <= 0 {
			return Upload{}, invalid("bad size")
		}
		u.MaxBytes = *c.MaxBytes
	}
	if c.Size != nil {
		u.Size, u.SizeSet = *c.Size, true
	}
	return u, nil
}
