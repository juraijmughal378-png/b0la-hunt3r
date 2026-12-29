package samlguard

import (
	"encoding/base64"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AC second pass: a SAMLResponse
// carried in a JSON body (duplicate keys included) or
// a multipart field inventoried as nothing, while the
// form-encoded spelling was judged. Assertions are
// assembled at runtime.
func TestReview20261229bJSONAndMultipartSAML(t *testing.T) {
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
		"json":           `{"SAMLResponse":"` + unsigned + `"}`,
		"json duplicate": `{"SAMLResponse":"` + signed + `","SAMLResponse":"` + unsigned + `"}`,
		"json case":      `{"samlresponse":"` + unsigned + `"}`,
		"multipart": "Content-Disposition: form-data; name=\"SAMLResponse\"\r\n\r\n" +
			unsigned + "\r\n",
		// Positive control: form spelling still fires.
		"form": "SAMLResponse=" + unsigned,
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
	// A signed JSON assertion stays quiet signed, and an
	// unrelated JSON field invents nothing.
	entries := ex(`{"SAMLResponse":"` + signed + `"}`)
	if len(entries) != 1 || entries[0].Verdict != VerdictSignedAssertionShape {
		t.Errorf("signed json: entries = %+v", entries)
	}
	if entries := ex(`{"note":"hello"}`); len(entries) != 0 {
		t.Errorf("unrelated json flagged: %+v", entries)
	}
}
