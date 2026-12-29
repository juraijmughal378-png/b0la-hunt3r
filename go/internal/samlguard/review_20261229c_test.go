package samlguard

import (
	"encoding/base64"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AU third pass: a SAMLResponse
// or RelayState carried as a JSON array value
// ({"SAMLResponse":["…","…"]}) inventoried as nothing,
// while the string and duplicate-key spellings were
// judged. Assertions are assembled at runtime.
func TestReview20261229cJSONArraySAML(t *testing.T) {
	enc := func(s string) string {
		return base64.StdEncoding.EncodeToString([]byte(s))
	}
	unsigned := enc(`<Response><Assertion/></Response>`)
	signed := enc(`<Response><Assertion><Signature><SignedInfo/></Signature></Assertion></Response>`)
	ex := func(body string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://a.example.test/acs", RequestBody: body,
		}})
	}
	cases := map[string]string{
		"array unsigned":        `{"SAMLResponse":["` + unsigned + `"]}`,
		"array signed+unsigned": `{"SAMLResponse":["` + signed + `","` + unsigned + `"]}`,
		"nested array":          `{"SAMLResponse":[["` + unsigned + `"]]}`,
		// Positive control: string spelling still fires.
		"plain string": `{"SAMLResponse":"` + unsigned + `"}`,
	}
	for name, body := range cases {
		found := false
		for _, e := range ex(body) {
			if e.Verdict == VerdictUnsignedAssertionShape && e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: entries = %+v, want loud unsigned", name, ex(body))
		}
	}
	// A RelayState array pointing external is the same
	// open-redirect shape as the string spelling.
	found := false
	for _, e := range ex(`{"RelayState":["https://evil.example.test/"]}`) {
		if e.Verdict == VerdictRelayStateExternal && e.Loud {
			found = true
		}
	}
	if !found {
		t.Errorf("relay array: entries = %+v, want loud external",
			ex(`{"RelayState":["https://evil.example.test/"]}`))
	}
	// A signed-only array stays quiet signed.
	entries := ex(`{"SAMLResponse":["` + signed + `"]}`)
	if len(entries) != 1 || entries[0].Verdict != VerdictSignedAssertionShape {
		t.Errorf("signed array: entries = %+v", entries)
	}
}
