package samlguard

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Disguised parameter names (fullwidth/math-bold) are
// still the SAML parameter a lenient SP reads.
func TestReviewDisguisedParamNames(t *testing.T) {
	for _, name := range []string{"ＳＡＭＬResponse", "𝐒𝐀𝐌𝐋𝐑𝐞𝐬𝐩𝐨𝐧𝐬𝐞"} {
		entries := Analyze([]models.Exchange{
			postACS(name + "=" + url.QueryEscape(b64(unsignedXML))),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictUnsignedAssertionShape {
			t.Fatalf("param %q evaded inventory: %+v", name, entries)
		}
	}
}

// Secret/email/comma identity labels must not print, and
// spelling twins aggregate.
func TestReviewIdentityLeaks(t *testing.T) {
	for _, label := range []string{"whsec_abc123def456", "alice@example.test", "alice,bob"} {
		ex := postACS("SAMLResponse=" + url.QueryEscape(b64(unsignedXML)))
		ex.IdentityLabel = label
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 || strings.Contains(entries[0].Detail(), label) ||
			strings.Contains(strings.Join(entries[0].Identities, ","), label) {
			t.Fatalf("identity %q leaked: %+v", label, entries)
		}
	}
	a := postACS("SAMLResponse=" + url.QueryEscape(b64(unsignedXML)))
	b := postACS("SAMLResponse=" + url.QueryEscape(b64(unsignedXML)))
	b.IdentityLabel = "𝐚lice"
	entries := Analyze([]models.Exchange{a, b})
	if len(entries) != 1 || len(entries[0].Identities) != 1 {
		t.Fatalf("identity twin split: %+v", entries)
	}
}

// Host pooling across templates is pinned deliberate
// behaviour (TestCoverageAggregationNormalisesMethodAndDedupes:
// scheme/host do not split a group) — left alone.

// RelayState to the punycode/aton spelling of the target
// host is same-host, not external.
func TestReviewRelaySameHostSpellings(t *testing.T) {
	ex := postACS("RelayState=" + url.QueryEscape("https://bücher.example.test/home"))
	ex.URL = "https://xn--bcher-kva.example.test/saml/acs"
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("punycode same-host relay judged external: %+v", entries)
	}
	ex = postACS("RelayState=" + url.QueryEscape("http://2130706433/home"))
	ex.URL = "http://localhost/saml/acs"
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("aton loopback relay judged external: %+v", entries)
	}
	// Positive control: genuinely external still loud.
	ex = postACS("RelayState=" + url.QueryEscape("https://evil.example.net/phish"))
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 1 ||
		entries[0].Verdict != VerdictRelayStateExternal {
		t.Fatalf("positive control lost: %+v", entries)
	}
}

// Hand-built Detail: no secret, no negative/duplicate
// inflation.
func TestReviewDetailHandBuilt(t *testing.T) {
	d := Entry{Method: "POST", Template: "/saml/whsec_abc123def456",
		Verdict: VerdictRelayStateExternal, Hits: -3,
		Identities: []string{"whsec_abc123def456", "whsec_abc123def456"},
		Hosts:      []string{"whsec_abc123def456.example.test"},
		Statuses:   []int{200, 200}}.Detail()
	if strings.Contains(d, "whsec_abc123def456") || strings.Contains(d, "-3") ||
		strings.Count(d, "200") != 1 {
		t.Fatalf("hand-built Detail leaked/inflated: %s", d)
	}
}
