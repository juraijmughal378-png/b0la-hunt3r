package samlguard

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

const unsignedXML = `<saml:Assertion ID="fake"><saml:Subject>sample</saml:Subject></saml:Assertion>`
const signedXML = `<saml:Response><ds:Signature><ds:SignedInfo/></ds:Signature><saml:Assertion ID="fake"/></saml:Response>`

func postACS(body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "POST", Status: 200,
		URL: "https://app.example.test/saml/acs", RequestBody: body}
}

func TestUnsignedAssertionLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		postACS("SAMLResponse=" + url.QueryEscape(b64(unsignedXML))),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnsignedAssertionShape || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "sample") {
		t.Fatalf("detail leaks assertion content: %s", entries[0].Detail())
	}
}

func TestSignedAssertionQuietQueryParam(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/saml/acs?SAMLResponse=" + url.QueryEscape(b64(signedXML))},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSignedAssertionShape || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestRelayStateExternalLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		postACS("SAMLResponse=" + url.QueryEscape(b64(signedXML)) +
			"&RelayState=" + url.QueryEscape("https://evil.example.net/phish")),
		postACS("RelayState=" + url.QueryEscape("/dashboard")),
		postACS("RelayState=" + url.QueryEscape("https://app.example.test/home")),
	})
	by := verdicts(entries)
	e, ok := by[VerdictRelayStateExternal]
	if !ok || !e.Loud || e.Hits != 1 || len(e.Hosts) != 1 || e.Hosts[0] != "evil.example.net" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), "phish") {
		t.Fatalf("detail leaks relay path: %s", e.Detail())
	}
}

func TestPlaintextHTTPLoudLocalhostExempt(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "http://app.example.test/saml/acs",
			RequestBody: "SAMLRequest=" + url.QueryEscape(b64(`<samlp:AuthnRequest/>`))},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "http://localhost:8080/saml/acs",
			RequestBody: "SAMLRequest=" + url.QueryEscape(b64(`<samlp:AuthnRequest/>`))},
	})
	by := verdicts(entries)
	if e, ok := by[VerdictPlaintextHTTP]; !ok || !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestMetadataServedQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://idp.example.test/saml/metadata",
			ResponseBody: `<md:EntityDescriptor entityID="fake"/>`},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://idp.example.test/federation",
			ResponseBody: `<EntityDescriptor/>`},
		{IdentityLabel: "bob", Method: "GET", Status: 404,
			URL: "https://idp.example.test/saml/metadata"},
	})
	hits := 0
	for _, e := range entries {
		if e.Verdict != VerdictMetadataServed || e.Loud {
			t.Fatalf("entries = %+v", entries)
		}
		hits += e.Hits
	}
	if hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestUndecodableQuietAndNonSAMLDecodedIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		postACS("SAMLResponse=" + url.QueryEscape("!!!not-base64!!!")),
		postACS("SAMLResponse=" + url.QueryEscape(b64("hello world"))),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUndecodable || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationAndDetailAndTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		postACS("SAMLResponse=" + url.QueryEscape(b64(unsignedXML))),
		{IdentityLabel: "bob", Method: "POST", Status: 302,
			URL:         "https://app.example.test/saml/acs",
			RequestBody: "SAMLResponse=" + url.QueryEscape(b64(unsignedXML))},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 || len(entries[0].Statuses) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictUnsignedAssertionShape, VerdictSignedAssertionShape,
		VerdictRelayStateExternal, VerdictPlaintextHTTP,
		VerdictMetadataServed, VerdictUndecodable,
	} {
		e := Entry{Template: "/saml/acs", Method: "POST", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Hosts: []string{"evil.example.net"}}
		if d := e.Detail(); !strings.Contains(d, "/saml/acs") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/acs"); got != "/users/{id}/acs" {
		t.Fatalf("templateOf = %q", got)
	}
}
