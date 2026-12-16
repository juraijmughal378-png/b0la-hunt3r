package samlguard

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 4 (2026-12-16): adversarial FP/TP shapes.

// A Signature lookalike, or one quoted in a comment/CDATA,
// does not sign an assertion; a second unsigned assertion
// beside a signed one is the wrapping shape and must not
// hide behind the signed verdict.
func TestHardeningSignatureShapes(t *testing.T) {
	for _, xml := range []string{
		`<saml:Assertion ID="x"/><x:NotSignature/>`,
		`<saml:Assertion ID="x"/><!-- <ds:Signature/> -->`,
		`<saml:Assertion ID="x"/><![CDATA[<ds:Signature/>]]>`,
		`<saml:Assertion ID="x"/><foo note="ds:Signature"/>`,
		`<!-- <saml:Assertion ID="x"/> --><saml:Response/>`,
	} {
		entries := Analyze([]models.Exchange{
			postACS("SAMLResponse=" + url.QueryEscape(b64(xml))),
		})
		by := verdicts(entries)
		if strings.Contains(xml, "Response") && !strings.Contains(xml, "NotSignature") &&
			strings.HasPrefix(xml, "<!--") {
			if len(entries) != 0 {
				t.Errorf("xml %q entries = %+v, want none (commented assertion)", xml, entries)
			}
			continue
		}
		if _, ok := by[VerdictUnsignedAssertionShape]; !ok {
			t.Errorf("xml %q entries = %+v, want unsigned loud", xml, entries)
		}
		if _, ok := by[VerdictSignedAssertionShape]; ok {
			t.Errorf("xml %q entries = %+v, lookalike must not sign", xml, entries)
		}
	}
	// Wrapping shape: one signed + one extra unsigned
	// assertion. The unsigned verdict must surface.
	xml := `<saml:Response><ds:Signature><ds:SignedInfo/></ds:Signature>` +
		`<saml:Assertion ID="signed"/><saml:Assertion ID="attacker"/></saml:Response>`
	entries := Analyze([]models.Exchange{
		postACS("SAMLResponse=" + url.QueryEscape(b64(xml))),
	})
	if _, ok := verdicts(entries)[VerdictUnsignedAssertionShape]; !ok {
		t.Fatalf("wrapping entries = %+v, want unsigned loud", entries)
	}
}

// RelayState spellings browsers resolve off-host:
// backslash authority, tab/C0 cleanup. A trailing-dot
// spelling of the same host is not external.
func TestHardeningRelayStateSpellings(t *testing.T) {
	for _, relay := range []string{
		`\\evil.example.net/phish`,
		`/\evil.example.net/phish`,
		"https:\\\\evil.example.net/phish",
		"\x01https://evil.example.net/phish",
		"ht\ttps://evil.example.net/phish",
	} {
		entries := Analyze([]models.Exchange{
			postACS("RelayState=" + url.QueryEscape(relay)),
		})
		e, ok := verdicts(entries)[VerdictRelayStateExternal]
		if !ok || len(e.Hosts) != 1 || e.Hosts[0] != "evil.example.net" {
			t.Errorf("relay %q entries = %+v, want external evil.example.net", relay, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		postACS("RelayState=" + url.QueryEscape("https://app.example.test./home")),
	})
	if _, ok := verdicts(entries)[VerdictRelayStateExternal]; ok {
		t.Fatalf("trailing-dot same host entries = %+v, want no external", entries)
	}
}

// Empty SAML parameters over http carry nothing to expose;
// the whole 127/8 loopback range is local. Metadata needs
// an EntityDescriptor element or a metadata path segment,
// not the word in prose or a lookalike path.
func TestHardeningPlaintextAndMetadata(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "http://app.example.test/saml/acs", RequestBody: "SAMLResponse=&RelayState="},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "http://127.0.0.2:8080/saml/acs",
			RequestBody: "SAMLRequest=" + url.QueryEscape(b64(`<samlp:AuthnRequest/>`))},
	})
	if _, ok := verdicts(entries)[VerdictPlaintextHTTP]; ok {
		t.Fatalf("entries = %+v, want no plaintext verdict", entries)
	}
	for _, ex := range []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://idp.example.test/federation",
			ResponseBody: `<html><body>Our EntityDescriptor is available on request.</body></html>`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://idp.example.test/saml/metadatax",
			ResponseBody: `<html><body>hi</body></html>`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://idp.example.test/federation",
			ResponseBody: `<!-- <md:EntityDescriptor/> -->`},
	} {
		entries := Analyze([]models.Exchange{ex})
		if _, ok := verdicts(entries)[VerdictMetadataServed]; ok {
			t.Errorf("url %s body %q entries = %+v, want no metadata verdict",
				ex.URL, ex.ResponseBody, entries)
		}
	}
	// Real metadata still counts (pin).
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://idp.example.test/federation/metadata",
			ResponseBody: `<md:EntityDescriptor entityID="fake"/>`},
	})
	if _, ok := verdicts(entries)[VerdictMetadataServed]; !ok {
		t.Fatalf("entries = %+v, want metadata quiet", entries)
	}
}

// Duplicate parameters: a second SAMLResponse / RelayState
// is what some stacks read, so judging only the first
// misses the unsigned/external second value.
func TestHardeningDuplicateParamsJudged(t *testing.T) {
	body := "SAMLResponse=" + url.QueryEscape(b64(signedXML)) +
		"&SAMLResponse=" + url.QueryEscape(b64(unsignedXML)) +
		"&RelayState=" + url.QueryEscape("/dashboard") +
		"&RelayState=" + url.QueryEscape("https://evil.example.net/phish")
	entries := Analyze([]models.Exchange{postACS(body)})
	by := verdicts(entries)
	if _, ok := by[VerdictUnsignedAssertionShape]; !ok {
		t.Fatalf("entries = %+v, want unsigned loud from duplicate", entries)
	}
	if _, ok := by[VerdictRelayStateExternal]; !ok {
		t.Fatalf("entries = %+v, want external relay from duplicate", entries)
	}
	// Huge relay host is capped, not echoed whole.
	huge := "https://" + strings.Repeat("a", 400) + ".example.net/"
	entries = Analyze([]models.Exchange{
		postACS("RelayState=" + url.QueryEscape(huge)),
	})
	for _, e := range entries {
		for _, h := range e.Hosts {
			if len(h) > 253 {
				t.Fatalf("host echoed at %d bytes", len(h))
			}
		}
	}
}
