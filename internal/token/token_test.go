package token

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"aidanwoods.dev/go-paseto"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

var t0 = time.Date(2026, 12, 22, 10, 0, 0, 500, time.UTC)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func secret(b byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = b
	}
	return s
}

func ring(t testing.TB, c *clock, keys ...Key) *Ring {
	t.Helper()
	r, err := NewRing(keys, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func mustKey(t testing.TB, s string) key.Key {
	t.Helper()
	k, err := key.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustPrefix(t testing.TB, s string) key.Prefix {
	t.Helper()
	p, err := key.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func aDownload(t testing.TB) Download {
	return Download{Store: "docs", Key: mustKey(t, "kyc/passport.pdf"), Class: backend.ClassPII}
}

func aDirect(t testing.TB) Upload {
	return Upload{
		ID: "jti-1", Store: "docs", Mode: Direct, Key: mustKey(t, "a/b <&> \"c\".pdf"),
		Class: backend.ClassInternal, Visibility: backend.Public, MaxBytes: 10, Types: []string{"application/pdf", "image/*"},
		BoundMeta: `{"case":"é"}`, Size: 0, SizeSet: true, UploadID: "up/1", ObjectID: "oid-1",
	}
}

func anIntake(t testing.TB) Upload {
	return Upload{ID: "jti-2", Store: "docs", Mode: Intake, Prefix: mustPrefix(t, "kyc/")}
}

func TestRoundTrip(t *testing.T) {
	c := &clock{t0}
	r := ring(t, c, Key{"k1", secret(1)})

	d := aDownload(t)
	d.Inline = true
	s, exp, err := r.MintDownload(d, 90*time.Second+400*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.VerifyDownload(s)
	if err != nil {
		t.Fatal(err)
	}
	d.Issued, d.Expires = t0.Truncate(time.Second), t0.Truncate(time.Second).Add(90*time.Second)
	if !reflect.DeepEqual(got, d) || !exp.Equal(d.Expires) || got.Lifetime() != 90*time.Second {
		t.Errorf("download = %+v, want %+v", got, d)
	}

	minimalDirect := Upload{ID: "j", Store: "s", Mode: Direct, Key: mustKey(t, "k"), ObjectID: "o"}
	rootIntake := Upload{ID: "j", Store: "s", Mode: Intake, Class: backend.ClassSensitive, MaxBytes: 1, Types: []string{"image/png"}, BoundMeta: strings.Repeat("x", MaxBoundMeta)}
	for name, u := range map[string]Upload{
		"direct": aDirect(t), "intake": anIntake(t), "minimal direct": minimalDirect, "intake at the root": rootIntake,
	} {
		s, exp, err := r.MintUpload(u, time.Minute)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got, err := r.VerifyUpload(s)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		u.Issued, u.Expires = t0.Truncate(time.Second), t0.Truncate(time.Second).Add(time.Minute)
		if !reflect.DeepEqual(got, u) || !exp.Equal(u.Expires) {
			t.Errorf("%s = %+v, want %+v", name, got, u)
		}
	}
}

func TestMintRefuses(t *testing.T) {
	r := ring(t, &clock{t0}, Key{"k1", secret(1)})
	for name, edit := range map[string]func(*Download){
		"no store":  func(d *Download) { d.Store = "" },
		"no key":    func(d *Download) { d.Key = key.Key{} },
		"no class":  func(d *Download) { d.Class = backend.ClassUnset },
		"bad class": func(d *Download) { d.Class = 99 },
	} {
		d := aDownload(t)
		edit(&d)
		if s, _, err := r.MintDownload(d, time.Minute); !errors.Is(err, ErrInvalid) || s != "" {
			t.Errorf("download %s: %q %v", name, s, err)
		}
	}
	for name, edit := range map[string]func(*Upload){
		"no id":               func(u *Upload) { u.ID = "" },
		"no store":            func(u *Upload) { u.Store = "" },
		"no mode":             func(u *Upload) { u.Mode = 0 },
		"no key":              func(u *Upload) { u.Key = key.Key{} },
		"no object id":        func(u *Upload) { u.ObjectID = "" },
		"both key and prefix": func(u *Upload) { u.Prefix = mustPrefix(t, "a/") },
		"negative size":       func(u *Upload) { u.Size = -1 },
		"size but not set":    func(u *Upload) { u.Size, u.SizeSet = 5, false },
		"negative max":        func(u *Upload) { u.MaxBytes = -1 },
		"long bound_meta":     func(u *Upload) { u.BoundMeta = strings.Repeat("x", MaxBoundMeta+1) },
		"bound_meta not utf8": func(u *Upload) { u.BoundMeta = "\xff" },
		"bad class":           func(u *Upload) { u.Class = 99 },
	} {
		u := aDirect(t)
		edit(&u)
		if s, _, err := r.MintUpload(u, time.Minute); !errors.Is(err, ErrInvalid) || s != "" {
			t.Errorf("direct %s: %q %v", name, s, err)
		}
	}
	for name, edit := range map[string]func(*Upload){
		"key":       func(u *Upload) { u.Key = mustKey(t, "a") },
		"public":    func(u *Upload) { u.Visibility = backend.Public },
		"upload id": func(u *Upload) { u.UploadID = "x" },
		"object id": func(u *Upload) { u.ObjectID = "x" },
		"size":      func(u *Upload) { u.SizeSet = true },
	} {
		u := anIntake(t)
		edit(&u)
		if s, _, err := r.MintUpload(u, time.Minute); !errors.Is(err, ErrInvalid) || s != "" {
			t.Errorf("intake with %s: %q %v", name, s, err)
		}
	}
	if _, _, err := r.MintDownload(aDownload(t), 999*time.Millisecond); !errors.Is(err, ErrInvalid) {
		t.Errorf("sub-second ttl: %v", err)
	}
	long := aDownload(t)
	long.Key = mustKey(t, strings.Repeat("<", 1024)) // JSON writes each "<" as six bytes
	if s, _, err := r.MintDownload(long, time.Minute); !errors.Is(err, ErrTooLong) || s != "" {
		t.Errorf("over-long token: %d bytes, %v", len(s), err)
	}
}

// forge encrypts raw claims with a ring key, as only RumbuFS could.
func forge(t testing.TB, claims map[string]any, kid string, sec []byte, purpose string) string {
	t.Helper()
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := paseto.NewTokenFromClaimsJSON(b, []byte(kid))
	if err != nil {
		t.Fatal(err)
	}
	k, err := paseto.V4SymmetricKeyFromBytes(sec)
	if err != nil {
		t.Fatal(err)
	}
	return tok.V4Encrypt(k, []byte(purpose))
}

func edited(base map[string]any, name string, v any) map[string]any {
	out := map[string]any{}
	for k, x := range base {
		out[k] = x
	}
	if v == nil {
		delete(out, name)
	} else {
		out[name] = v
	}
	return out
}

func TestVerifyRefusesClaims(t *testing.T) {
	r := ring(t, &clock{t0}, Key{"k1", secret(1)})
	iat, exp := "2026-12-22T10:00:00Z", "2026-12-22T10:01:00Z"
	down := map[string]any{"store": "s", "key": "k", "cls": "pii", "disp": "attachment", "iat": iat, "exp": exp}
	direct := map[string]any{"jti": "j", "store": "s", "mode": "direct", "key": "k", "vis": "private", "oid": "o", "iat": iat, "exp": exp}
	intake := map[string]any{"jti": "j", "store": "s", "mode": "intake", "prefix": "", "iat": iat, "exp": exp}

	verifyD := func(m map[string]any) error {
		_, err := r.VerifyDownload(forge(t, m, "k1", secret(1), purposeDownload))
		return err
	}
	verifyU := func(m map[string]any) error {
		_, err := r.VerifyUpload(forge(t, m, "k1", secret(1), purposeUpload))
		return err
	}
	if err := errors.Join(verifyD(down), verifyU(direct), verifyU(intake)); err != nil {
		t.Fatalf("the unedited claims must verify: %v", err)
	}

	type edit struct {
		name string
		v    any
	}
	run := func(kind string, base map[string]any, verify func(map[string]any) error, edits []edit) {
		for _, e := range edits {
			if err := verify(edited(base, e.name, e.v)); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s with %s=%v: %v", kind, e.name, e.v, err)
			}
		}
	}
	times := []edit{{"exp", nil}, {"iat", nil}, {"exp", iat}, {"exp", "2026-12-22T09:00:00Z"}, {"exp", 5}, {"surprise", true}, {"store", nil}, {"store", ""}}
	run("download", down, verifyD, append(times,
		edit{"key", nil}, edit{"key", "a/../b"}, edit{"key", ""}, edit{"cls", nil}, edit{"cls", ""}, edit{"cls", "PII"}, edit{"cls", "secret"},
		edit{"disp", nil}, edit{"disp", "Inline"}))
	run("direct", direct, verifyU, append(times,
		edit{"jti", nil}, edit{"mode", nil}, edit{"mode", "Direct"}, edit{"mode", "intake"}, edit{"key", nil}, edit{"key", "\x01"}, edit{"prefix", "a/"},
		edit{"vis", nil}, edit{"vis", "Public"}, edit{"vis", ""}, edit{"cls", ""}, edit{"cls", "top"}, edit{"oid", nil},
		edit{"max_bytes", 0}, edit{"max_bytes", -1}, edit{"max_bytes", 1.5}, edit{"size", -1}, edit{"bound_meta", strings.Repeat("x", 1025)}))
	run("intake", intake, verifyU, append(times,
		edit{"prefix", nil}, edit{"prefix", "a/../"}, edit{"key", "k"}, edit{"vis", "private"}, edit{"vis", "public"},
		edit{"upload_id", "u"}, edit{"oid", "o"}, edit{"size", 1}))
}

func TestVerifyRefusesStrings(t *testing.T) {
	c := &clock{t0}
	r := ring(t, c, Key{"k1", secret(1)})
	d, _, err := r.MintDownload(aDownload(t), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	u, _, err := r.MintUpload(anIntake(t), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.VerifyUpload(d); !errors.Is(err, ErrInvalid) {
		t.Errorf("a download token used as an upload token: %v", err)
	}
	if _, err := r.VerifyDownload(u); !errors.Is(err, ErrInvalid) {
		t.Errorf("an upload token used as a download token: %v", err)
	}

	pub := paseto.NewV4AsymmetricSecretKey()
	pt := paseto.NewToken()
	pt.SetFooter([]byte("k1"))
	dot := strings.LastIndex(d, ".")
	for name, s := range map[string]string{
		"empty":           "",
		"header only":     header,
		"no footer":       d[:dot],
		"empty footer":    d[:dot+1],
		"extra section":   d + ".x",
		"truncated":       d[:dot-4] + d[dot:],
		"line break":      d[:20] + "\n" + d[20:],
		"padding":         d + "=",
		"space":           " " + d,
		"other version":   "v3.local." + d[len(header):],
		"public purpose":  pt.V4Sign(pub, []byte(purposeDownload)),
		"over the length": header + strings.Repeat("A", MaxLen) + d[dot:],
		"not a token":     "hello",
	} {
		if _, err := r.VerifyDownload(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Any single changed character is refused. In the footer it may name a
	// key the ring does not hold, which is ErrRevoked.
	for i := len(header); i < len(d); i++ {
		b := byte('A')
		if d[i] == 'A' {
			b = 'B'
		}
		_, err := r.VerifyDownload(d[:i] + string(b) + d[i+1:])
		if !errors.Is(err, ErrInvalid) && (i <= dot || !errors.Is(err, ErrRevoked)) {
			t.Errorf("character %d changed: %v", i, err)
		}
	}
}

// The library refuses these spellings too, so canonical is tested on its own.
func TestCanonical(t *testing.T) {
	for s, want := range map[string]bool{
		"v4.local.AAAA.azE":   true,
		"v4.local.AAAA":       false,
		"v4.local.AAAA.":      false,
		"v4.local..azE":       false,
		"v4.local.AAAA.azE.x": false,
		"v4.local.AA\nAA.azE": false,
		"v4.local.AAAA.az\rE": false,
		"v4.local.AAAA.azF":   false, // the same bytes as azE, with a stray bit
		"v4.local.AAAA.azE=":  false,
		"v4.local.AA+A.azE":   false,
		"V4.local.AAAA.azE":   false,
	} {
		if got := canonical(s); got != want {
			t.Errorf("canonical(%q) = %v", s, got)
		}
	}
}

// Good claims sealed for the other purpose are refused by the purpose alone.
func TestPurposeIsBound(t *testing.T) {
	r := ring(t, &clock{t0}, Key{"k1", secret(1)})
	iat, exp := "2026-12-22T10:00:00Z", "2026-12-22T10:01:00Z"
	down := map[string]any{"store": "s", "key": "k", "cls": "pii", "disp": "attachment", "iat": iat, "exp": exp}
	up := map[string]any{"jti": "j", "store": "s", "mode": "intake", "prefix": "", "iat": iat, "exp": exp}
	for _, p := range []string{purposeUpload, "", "rumbufs/download/v2"} {
		if _, err := r.VerifyDownload(forge(t, down, "k1", secret(1), p)); !errors.Is(err, ErrInvalid) {
			t.Errorf("download claims sealed for %q: %v", p, err)
		}
	}
	for _, p := range []string{purposeDownload, "", "rumbufs/upload/v2"} {
		if _, err := r.VerifyUpload(forge(t, up, "k1", secret(1), p)); !errors.Is(err, ErrInvalid) {
			t.Errorf("upload claims sealed for %q: %v", p, err)
		}
	}
}

func TestExpiryAfterSignature(t *testing.T) {
	c := &clock{t0}
	r := ring(t, c, Key{"k1", secret(1)})
	s, exp, err := r.MintDownload(aDownload(t), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c.t = exp.Add(-time.Nanosecond)
	if _, err := r.VerifyDownload(s); err != nil {
		t.Errorf("just before expiry: %v", err)
	}
	c.t = exp
	if _, err := r.VerifyDownload(s); !errors.Is(err, ErrExpired) {
		t.Errorf("at expiry: %v", err)
	}
	// Another key under the same ID: the token is expired and forged, and only
	// "invalid" may be said.
	other := ring(t, c, Key{"k1", secret(9)})
	if _, err := other.VerifyDownload(s); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrExpired) {
		t.Errorf("forged and expired: %v", err)
	}
	u, exp, err := r.MintUpload(aDirect(t), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c.t = exp
	if _, err := r.VerifyUpload(u); !errors.Is(err, ErrExpired) {
		t.Errorf("upload at expiry: %v", err)
	}
}

func TestRotation(t *testing.T) {
	c := &clock{t0}
	old := ring(t, c, Key{"k1", secret(1)})
	s, _, err := old.MintDownload(aDownload(t), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	both := ring(t, c, Key{"k2", secret(2)}, Key{"k1", secret(1)})
	if _, err := both.VerifyDownload(s); err != nil {
		t.Errorf("a rotated key must still verify: %v", err)
	}
	fresh, _, err := both.MintDownload(aDownload(t), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.VerifyDownload(fresh); !errors.Is(err, ErrRevoked) {
		t.Errorf("the first key must sign: %v", err)
	}
	if _, err := ring(t, c, Key{"k2", secret(2)}).VerifyDownload(s); !errors.Is(err, ErrRevoked) {
		t.Errorf("a removed key: %v", err)
	}
}

func TestNewRingRefuses(t *testing.T) {
	for name, keys := range map[string][]Key{
		"none":      nil,
		"no id":     {{"", secret(1)}},
		"duplicate": {{"a", secret(1)}, {"a", secret(2)}},
		"short":     {{"a", secret(1)[:31]}},
		"long":      {{"a", append(secret(1), 1)}},
	} {
		if _, err := NewRing(keys, time.Now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestErrorsHoldNoClaims(t *testing.T) {
	r := ring(t, &clock{t0}, Key{"k1", secret(1)})
	iat, exp := "2026-12-22T10:00:00Z", "2026-12-22T10:01:00Z"
	s := forge(t, map[string]any{"store": "canary", "key": "canary/../x", "cls": "canary", "disp": "canary", "iat": iat, "exp": exp}, "k1", secret(1), purposeDownload)
	_, err := r.VerifyDownload(s)
	if err == nil || strings.Contains(err.Error(), "canary") || strings.Contains(err.Error(), s[:20]) {
		t.Errorf("error = %v", err)
	}
	s = forge(t, map[string]any{"canary": 1, "iat": iat, "exp": exp}, "k1", secret(1), purposeUpload)
	if _, err := r.VerifyUpload(s); err == nil || strings.Contains(err.Error(), "canary") {
		t.Errorf("error = %v", err)
	}
}

func FuzzVerify(f *testing.F) {
	c := &clock{t0}
	r := ring(f, c, Key{"k1", secret(1)})
	d, _, err := r.MintDownload(aDownload(f), time.Minute)
	if err != nil {
		f.Fatal(err)
	}
	u, _, err := r.MintUpload(aDirect(f), time.Minute)
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{d, u, "", header, header + "AA.azE", d[:40]} {
		f.Add(s)
	}
	// Every fuzz worker mints its own seeds, and no two mints are alike, so the
	// test compares claims: whatever is accepted says exactly what was minted.
	issued := t0.Truncate(time.Second)
	wantD, wantU := aDownload(f), aDirect(f)
	wantD.Issued, wantD.Expires = issued, issued.Add(time.Minute)
	wantU.Issued, wantU.Expires = issued, issued.Add(time.Minute)
	f.Fuzz(func(t *testing.T, s string) {
		if got, err := r.VerifyDownload(s); err == nil && !reflect.DeepEqual(got, wantD) {
			t.Errorf("accepted download claims that were never minted: %+v", got)
		}
		if got, err := r.VerifyUpload(s); err == nil && !reflect.DeepEqual(got, wantU) {
			t.Errorf("accepted upload claims that were never minted: %+v", got)
		}
	})
}
