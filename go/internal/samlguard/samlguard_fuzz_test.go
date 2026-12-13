package samlguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/saml/acs",
		"SAMLResponse=PHNhbWw6QXNzZXJ0aW9uLz4=&RelayState=https%3A%2F%2Fevil.example.net%2F", "", 200)
	f.Add("http://app.example.test/saml/metadata", "", "<EntityDescriptor/>", 200)
	f.Add("https://app.example.test/", "SAMLResponse=!!!", "", 302)
	f.Fuzz(func(t *testing.T, rawURL, reqBody, respBody string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", URL: rawURL,
				RequestBody: reqBody, ResponseBody: respBody, Status: status},
		})
		known := map[string]bool{
			VerdictUnsignedAssertionShape: true,
			VerdictSignedAssertionShape:   true,
			VerdictRelayStateExternal:     true,
			VerdictPlaintextHTTP:          true,
			VerdictMetadataServed:         true,
			VerdictUndecodable:            true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
