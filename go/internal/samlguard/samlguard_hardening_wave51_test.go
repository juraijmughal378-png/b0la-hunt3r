package samlguard

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave51ACS(identity, method, rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, Status: 200, URL: rawURL, RequestBody: body}
}

func TestWave51IdentityMethodPadding(t *testing.T) {
	body := "SAMLResponse=" + url.QueryEscape(b64(unsignedXML))
	entries := Analyze([]models.Exchange{
		wave51ACS("alice", "POST", "https://app.example.test/saml/acs", body),
		wave51ACS(" alice ", " post ", "https://app.example.test/saml/acs", body),
		wave51ACS("alice\nFAKE", "P OST", "https://app.example.test/saml/acs", body),
		wave51ACS("alice\u200b", "POST\u00a0", "https://app.example.test/saml/acs", body),
	})
	if len(entries) != 1 || entries[0].Hits != 4 {
		t.Fatalf("want one aggregated entry with 4 hits, got %+v", entries)
	}
	if len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("identities = %v", entries[0].Identities)
	}
	if strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("Detail carries injected line: %q", entries[0].Detail())
	}
}

// Loopback spellings are not plaintext exposure; a
// percent-encoded public host is still judged, not dropped.
func TestWave51LoopbackSpellings(t *testing.T) {
	body := "SAMLResponse=" + url.QueryEscape(b64(signedXML))
	for _, rawURL := range []string{
		"http://127.1/saml/acs",
		"http://2130706433/saml/acs",
		"http://0x7f000001/saml/acs",
		"http://[::ffff:127.0.0.1]/saml/acs",
		"http://localhost./saml/acs",
		"http://%6cocalhost/saml/acs",
	} {
		for _, e := range Analyze([]models.Exchange{wave51ACS("alice", "POST", rawURL, body)}) {
			if e.Verdict == VerdictPlaintextHTTP {
				t.Fatalf("%s read as plaintext exposure: %+v", rawURL, e)
			}
		}
	}
	entries := Analyze([]models.Exchange{
		wave51ACS("alice", "POST", "http://%61pp.example.test/saml/acs", body),
	})
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictPlaintextHTTP {
			found = true
		}
	}
	if !found {
		t.Fatalf("percent-encoded public host dropped: %+v", entries)
	}
}

// Semicolon-separated parameters are judged like &-separated.
func TestWave51SemicolonParams(t *testing.T) {
	rawURL := "https://app.example.test/saml/acs?SAMLResponse=" +
		url.QueryEscape(b64(unsignedXML)) +
		";RelayState=" + url.QueryEscape("https://evil.example.net/phish")
	by := verdicts(Analyze([]models.Exchange{
		wave51ACS("alice", "POST", rawURL, ""),
	}))
	if _, ok := by[VerdictUnsignedAssertionShape]; !ok {
		t.Fatalf("semicolon SAMLResponse missed: %+v", by)
	}
	if _, ok := by[VerdictRelayStateExternal]; !ok {
		t.Fatalf("semicolon RelayState missed: %+v", by)
	}
	// Percent-encoded external relay host is external.
	by = verdicts(Analyze([]models.Exchange{
		wave51ACS("alice", "POST", "https://app.example.test/saml/acs",
			"RelayState="+url.QueryEscape("https://%65vil.example.net/phish")),
	}))
	if _, ok := by[VerdictRelayStateExternal]; !ok {
		t.Fatalf("percent-encoded relay host missed: %+v", by)
	}
}

// Assertion/Signature markup quoted in an attribute value or a
// processing instruction neither creates nor signs an assertion.
func TestWave51QuotedAssertionSignature(t *testing.T) {
	quotedSig := `<saml:Response note="<ds:Signature >"><saml:Assertion ID="x"/></saml:Response>`
	by := verdicts(Analyze([]models.Exchange{
		wave51ACS("alice", "POST", "https://app.example.test/saml/acs",
			"SAMLResponse="+url.QueryEscape(b64(quotedSig))),
	}))
	if _, ok := by[VerdictUnsignedAssertionShape]; !ok {
		t.Fatalf("attribute-quoted Signature credited: %+v", by)
	}
	quotedAssertion := `<saml:Response note="<saml:Assertion >"></saml:Response>`
	entries := Analyze([]models.Exchange{
		wave51ACS("alice", "POST", "https://app.example.test/saml/acs",
			"SAMLResponse="+url.QueryEscape(b64(quotedAssertion))),
	})
	if len(entries) != 0 {
		t.Fatalf("attribute-quoted Assertion counted: %+v", entries)
	}
	pi := `<?pi <saml:Assertion> ?><saml:Response/>`
	entries = Analyze([]models.Exchange{
		wave51ACS("alice", "POST", "https://app.example.test/saml/acs",
			"SAMLResponse="+url.QueryEscape(b64(pi))),
	})
	if len(entries) != 0 {
		t.Fatalf("PI-quoted Assertion counted: %+v", entries)
	}
}

// Token-shaped host labels never reach Hosts/Detail; template
// carries no decoded control characters; determinism holds.
func TestWave51HostFoldingDeterminism(t *testing.T) {
	input := []models.Exchange{
		wave51ACS("bob", "POST", "https://app.example.test/saml/acs%0AFAKE",
			"RelayState="+url.QueryEscape("https://aGVsbG9zZWNyZXR0b2tlbnZhbHVl.evil.example.net/x")),
		wave51ACS("alice", "POST", "https://app.example.test/saml/acs",
			"SAMLResponse="+url.QueryEscape(b64(unsignedXML))),
	}
	got := Analyze(input)
	reversed := []models.Exchange{input[1], input[0]}
	if want := Analyze(reversed); !reflect.DeepEqual(got, want) {
		t.Fatalf("order-dependent: %+v vs %+v", got, want)
	}
	for _, e := range got {
		if strings.Contains(e.Detail(), "aGVsbG9zZWNyZXR0b2tlbnZhbHVl") ||
			strings.Contains(e.Template, "\n") {
			t.Fatalf("leak in entry %+v detail %q", e, e.Detail())
		}
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("empty input: %+v", entries)
	}
}
