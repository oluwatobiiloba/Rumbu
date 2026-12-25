package token

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/frozen"
)

// TestFrozenClaims holds the claims and the purposes. Replicas of two versions
// share a signing ring during an upgrade, so each must read the other's tokens.
func TestFrozenClaims(t *testing.T) {
	lines := append(frozen.JSONFields("download ", reflect.TypeFor[downloadClaims]()), frozen.JSONFields("upload ", reflect.TypeFor[uploadClaims]())...)
	frozen.Check(t, "claims", append(lines,
		"header "+header, "purpose "+purposeDownload, "purpose "+purposeUpload,
		"mode "+modeDirect, "mode "+modeIntake, "disp "+dispAttachment, "disp "+dispInline))
}

// frozenAt is when the stored tokens were minted.
var frozenAt = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func frozenTokens(t *testing.T) (Download, Upload, Upload) {
	t.Helper()
	exp := frozenAt.Add(time.Hour)
	return Download{Store: "docs", Key: mustKey(t, "kyc/a é.pdf"), Class: backend.ClassPII, Inline: true, Issued: frozenAt, Expires: exp},
		Upload{
			ID: "01a2aa02-e4a6-7d97-ba56-388c210f2d52", Store: "docs", Mode: Intake, Prefix: mustPrefix(t, "inbox/"), Class: backend.ClassSensitive,
			MaxBytes: 1 << 20, Types: []string{"image/png"}, BoundMeta: "case 7", Issued: frozenAt, Expires: exp,
		},
		Upload{
			ID: "01a2aa02-e500-78f3-ba1c-d3120f074a50", Store: "docs", Mode: Direct, Key: mustKey(t, "big/a.bin"), Class: backend.ClassNone,
			Visibility: backend.Public, MaxBytes: 1 << 30, Size: 1 << 29, SizeSet: true, UploadID: "u-1",
			ObjectID: "01a2aa02-e4a6-7d97-ba56-388c210f2d52", Issued: frozenAt, Expires: exp,
		}
}

// TestFrozenTokens reads tokens that were minted once and stored, with a key
// used nowhere else. A version that refuses them breaks links and uploads that
// are in use while it is rolled out.
func TestFrozenTokens(t *testing.T) {
	const path = "testdata/frozen/tokens.txt"
	r, err := NewRing([]Key{{ID: "frozen-v0.1", Secret: bytes.Repeat([]byte{0x21}, 32)}}, func() time.Time { return frozenAt })
	if err != nil {
		t.Fatal(err)
	}
	down, intake, direct := frozenTokens(t)
	if _, err := os.Stat(path); os.IsNotExist(err) && os.Getenv("UPDATE_FROZEN") == "1" {
		var out []string
		s, _, err := r.MintDownload(down, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
		for _, u := range []Upload{intake, direct} {
			if s, _, err = r.MintUpload(u, time.Hour); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		if err := os.WriteFile(path, []byte(strings.Join(out, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tok := strings.Fields(string(raw))
	if len(tok) != 3 {
		t.Fatalf("%d stored tokens, want 3", len(tok))
	}
	if got, err := r.VerifyDownload(tok[0]); err != nil || !reflect.DeepEqual(got, down) {
		t.Errorf("download token: %+v, %v", got, err)
	}
	for i, want := range []Upload{intake, direct} {
		if got, err := r.VerifyUpload(tok[i+1]); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("upload token %d: %+v, %v", i+1, got, err)
		}
	}
}
