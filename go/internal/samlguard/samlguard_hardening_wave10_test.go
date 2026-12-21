package samlguard

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func b64w10(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func verdictsW10(entries []Entry) map[string]bool {
	out := map[string]bool{}
	for _, e := range entries {
		out[e.Verdict] = true
	}
	return out
}

// Wave10: markup quoted inside a DOCTYPE internal subset
// must not credit a signature.
func TestWave10DoctypeSubsetQuotedSignature(t *testing.T) {
	for _, xml := range []string{
		`<!DOCTYPE r [ <!ENTITY x "a>b <Signature/>"> ]><Response><Assertion ID="1"/></Response>`,
		"<!DOCTYPE r [ <!-- x > <Signature/> --> ]><Response><Assertion ID=\"1\"/></Response>",
	} {
		entries := Analyze([]models.Exchange{{
			Method: "POST", URL: "https://sp.example.com/acs", Status: 200,
			RequestBody: "SAMLResponse=" + b64w10(xml),
		}})
		v := verdictsW10(entries)
		if !v[VerdictUnsignedAssertionShape] || v[VerdictSignedAssertionShape] {
			t.Errorf("doctype-quoted signature credited: %+v", entries)
		}
	}
}

// Wave10: encrypted-only assertion is inventoried quiet;
// ADFS / saml2 metadata paths count.
func TestWave10EncryptedAndMetadataShapes(t *testing.T) {
	enc := b64w10(`<Response><EncryptedAssertion><EncryptedData/></EncryptedAssertion></Response>`)
	entries := Analyze([]models.Exchange{{
		Method: "POST", URL: "https://sp.example.com/acs", Status: 200,
		RequestBody: "SAMLResponse=" + enc,
	}})
	if len(entries) != 1 || entries[0].Verdict != VerdictUndecodable || entries[0].Loud {
		t.Errorf("encrypted-only: %+v", entries)
	}
	for _, ex := range []models.Exchange{
		{Method: "GET", Status: 200, ResponseBody: `<html/>`,
			URL: "https://idp.example.com/FederationMetadata/2007-06/FederationMetadata.xml"},
		{Method: "GET", URL: "https://idp.example.com/saml2/metadata", Status: 200,
			ResponseBody: `<html/>`},
	} {
		if v := verdictsW10(Analyze([]models.Exchange{ex})); !v[VerdictMetadataServed] {
			t.Errorf("%s: metadata missed", ex.URL)
		}
	}
}

// Wave10: protocol-relative percent-encoded RelayState
// host is external; ideographic/fullwidth same-host
// spellings are not, and hosts are not mojibaked.
func TestWave10RelayStateHostSpellings(t *testing.T) {
	if got := externalHost("//evil%2ecom/x", "sp.example.com"); got != "evil.com" {
		t.Errorf("proto-relative pct host: %q", got)
	}
	if got := externalHost("https://sp\u3002example\u3002com/x", "sp.example.com"); got != "" {
		t.Errorf("ideographic same host flagged: %q", got)
	}
	if got := externalHost("https://ｅｖｉｌ.com/x", "sp.example.com"); got != "evil.com" {
		t.Errorf("fullwidth host: %q", got)
	}
	entries := Analyze([]models.Exchange{{
		Method: "GET", Status: 302,
		URL: "https://sp.example.com/acs?RelayState=%2F%2Fevil%252ecom%2Fx",
	}})
	if v := verdictsW10(entries); !v[VerdictRelayStateExternal] {
		t.Errorf("double-encoded relay missed: %+v", entries)
	}
}

// Wave10: bidi/format characters in identity, template
// and a hand-built Entry never reach Detail verbatim.
func TestWave10DetailBidiCleaned(t *testing.T) {
	unsigned := b64w10(`<Response><Assertion ID="1"/></Response>`)
	entries := Analyze([]models.Exchange{{
		Method: "POST", Status: 200, IdentityLabel: "alice\u202egnp",
		URL:         "https://sp.example.com/acs\u202egnp",
		RequestBody: "SAMLResponse=" + unsigned,
	}})
	if len(entries) != 1 {
		t.Fatalf("entries: %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "\u202e") ||
		strings.Contains(entries[0].Template, "\u202e") ||
		strings.Contains(strings.Join(entries[0].Identities, ","), "\u202e") {
		t.Errorf("bidi rode through: %+v detail=%q", entries[0], entries[0].Detail())
	}
	hand := Entry{Method: "PO\u202eST", Template: "/acs\nFAKE",
		Verdict: VerdictUnsignedAssertionShape, Identities: []string{"a\u202eb"}}
	if strings.ContainsAny(hand.Detail(), "\u202e\n") {
		t.Errorf("hand-built detail not cleaned: %q", hand.Detail())
	}
}

// Wave10: the ninth distinct SAMLResponse value is judged
// (cap raised from 8).
func TestWave10NinthParamJudged(t *testing.T) {
	var parts []string
	for i := 0; i < 8; i++ {
		parts = append(parts, "SAMLResponse="+b64w10(
			fmt.Sprintf(`<Response><Assertion ID="%d"><Signature/></Assertion></Response>`, i)))
	}
	parts = append(parts, "SAMLResponse="+b64w10(`<Response><Assertion ID="x"/></Response>`))
	entries := Analyze([]models.Exchange{{
		Method: "POST", URL: "https://sp.example.com/acs", Status: 200,
		RequestBody: strings.Join(parts, "&"),
	}})
	v := verdictsW10(entries)
	if !v[VerdictUnsignedAssertionShape] || !v[VerdictSignedAssertionShape] {
		t.Errorf("9th param hidden: %+v", entries)
	}
}
