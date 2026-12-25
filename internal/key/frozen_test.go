package key

import (
	"bytes"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/frozen"
)

// TestFrozenHMAC holds the redacted form of keys: with the same
// RUMBUFS_LOG_HMAC_KEY, a later version must give an object the same value, or
// archived audit logs no longer match new ones.
func TestFrozenHMAC(t *testing.T) {
	Init(bytes.Repeat([]byte{7}, 32))
	t.Cleanup(func() { Init(nil) })
	k, err := Parse("kyc/a.pdf")
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePrefix("kyc/")
	if err != nil {
		t.Fatal(err)
	}
	frozen.Check(t, "hmac", []string{
		"object " + Ref{Store: "docs", Key: k}.HMAC(),
		"prefix " + p.HMAC("docs"),
	})
}
