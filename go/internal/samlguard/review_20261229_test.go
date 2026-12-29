package samlguard

import (
	"encoding/base64"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane H: an Assertion beside an
// orphan SignedInfo (no Signature element anywhere)
// inventoried quiet as signed — SignedInfo alone signs
// nothing, and crediting it is the wrapping shape.
// Assertions are assembled at runtime.
func TestReview20261229OrphanSignedInfo(t *testing.T) {
	enc := func(s string) string {
		return base64.StdEncoding.EncodeToString([]byte(s))
	}
	orphan := enc(`<Response><Assertion/><SignedInfo/></Response>`)
	signed := enc(`<Response><Assertion><Signature><SignedInfo/></Signature></Assertion></Response>`)
	ex := func(id, host, value string) models.Exchange {
		return models.Exchange{
			IdentityLabel: id, Method: "POST", Status: 200,
			URL: "https://" + host + "/acs", RequestBody: "SAMLResponse=" + value,
		}
	}
	entries := Analyze([]models.Exchange{ex("alice", "a.example.test", orphan)})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnsignedAssertionShape ||
		!entries[0].Loud {
		t.Errorf("orphan SignedInfo: entries = %+v, want loud unsigned", entries)
	}
	// Positive control: a real Signature stays quiet signed.
	entries = Analyze([]models.Exchange{ex("alice", "a.example.test", signed)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSignedAssertionShape {
		t.Errorf("signed control: entries = %+v", entries)
	}
}
