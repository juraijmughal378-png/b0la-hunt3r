package basetag

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 40 reviewer second pass, mirroring the sri fixes:
// canonical host spellings, browser-rejected hosts,
// percent-encoded hosts, loopback downgrade, same-document
// scheme spellings, label folding, caps and template
// credential segments.

// Punycode/unicode, ideographic-dot and fullwidth
// spellings of the page host are the page host, not a
// cross-origin base. A Cyrillic homograph stays loud
// (pinned in wave 2).
func TestWave40SameHostSpellingsQuiet(t *testing.T) {
	cases := []struct{ pageURL, body string }{
		{"https://münchen.de/page", `<base href="https://xn--mnchen-3ya.de/app/">`},
		{"https://xn--mnchen-3ya.de/page", `<base href="https://münchen.de/app/">`},
		{"https://app.example.test/page", "<base href=\"https://app\u3002example\u3002test/app/\">"},
		{"https://app.example.test/page", "<base href=\"https://\uff41\uff50\uff50.example.test/app/\">"},
		{"https://app.example.test/page", `<base href="https://app.example.test./app/">`},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{page(tc.pageURL, tc.body)})
		if len(entries) != 1 || entries[0].Loud {
			t.Errorf("%s + %s = %+v, want one quiet entry", tc.pageURL, tc.body, entries)
		}
	}
}

// A base host a browser rejects outright (invalid IPv4
// candidate, IPv6 zone) re-roots nothing; a
// percent-encoded host loads from its decoded spelling.
func TestWave40BrowserRejectedAndPercentHosts(t *testing.T) {
	for _, body := range []string{
		`<base href="https://999.1.1.1/app/">`,
		`<base href="https://example.123/app/">`,
		`<base href="https://1.2.3.4.5/app/">`,
		`<base href="https://[fe80::1%25eth0]/app/">`,
	} {
		if entries := hardAnalyze(body); len(entries) != 0 {
			t.Errorf("%s = %+v, want silence", body, entries)
		}
	}
	entries := hardAnalyze(`<base href="https://%63dn.example.test/app/">`)
	if _, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok {
		t.Fatalf("percent-encoded cross host = %+v, want loud", entries)
	}
	entries = Analyze([]models.Exchange{page("https://cdn.example.test/page",
		`<base href="https://%63dn.example.test/app/">`)})
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("percent-encoded same host = %+v, want quiet", entries)
	}
}

// http loopback is potentially trustworthy: a loopback
// base on a public https page is cross-origin only, never
// also an http downgrade, and its shape says so.
func TestWave40LoopbackBaseNotDowngrade(t *testing.T) {
	for _, body := range []string{
		`<base href="http://localhost:8080/app/">`,
		`<base href="http://dev.localhost/app/">`,
		`<base href="http://127.0.0.1:8080/app/">`,
	} {
		entries := hardAnalyze(body)
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginBase ||
			len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != "base:cross-origin" {
			t.Errorf("%s = %+v, want cross-origin only", body, entries)
		}
	}
}

// https:?q, https:#f and https:. are same-document
// references, not an authority named "?" or ".".
func TestWave40SameDocumentSchemeSpellings(t *testing.T) {
	for _, body := range []string{
		`<base href="https:?q=1">`, `<base href="https:#f">`,
		`<base href="https:.">`, `<base href="https:..">`,
		`<base href="https:./app/">`,
	} {
		entries := hardAnalyze(body)
		if len(entries) != 1 || entries[0].Loud ||
			entries[0].Verdict != VerdictSameOriginBase {
			t.Errorf("%s = %+v, want one quiet same-origin entry", body, entries)
		}
	}
}

// Identity/method lookalike padding (zero-width, NBSP,
// fullwidth) aggregates to one entry, mirroring sri.
func TestWave40LabelFoldingAggregation(t *testing.T) {
	mk := func(id, method string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200,
			URL:          "https://app.example.test/page",
			ResponseBody: `<base href="https://evil.example.test/">`}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "GET"),
		mk("alice\u200b", "G\u200bET"),
		mk("\u00a0alice\u00a0", "G\u00a0ET"),
		mk("\uff41\uff4c\uff49\uff43\uff45", "\uff27\uff25\uff34"),
	})
	if len(entries) != 1 || entries[0].Hits != 4 ||
		entries[0].Method != "GET" ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("padding split the entry: %+v", entries)
	}
}

// Only an http(s) page a browser loads carries a base.
func TestWave40NonHTTPPageQuiet(t *testing.T) {
	for _, rawURL := range []string{
		"ftp://app.example.test/page", "ws://app.example.test/page",
		"https://999.1.1.1/page",
	} {
		entries := Analyze([]models.Exchange{page(rawURL,
			`<base href="https://evil.example.test/">`)})
		if len(entries) != 0 {
			t.Errorf("page %q = %+v, want silence", rawURL, entries)
		}
	}
}

// Credential template segments redact in the stored
// template and the Detail; identities cap at 64; a
// hand-built entry renders bounded, never negative hits.
func TestWave40TemplateCapsAndDetailBounds(t *testing.T) {
	entries := Analyze([]models.Exchange{page(
		"https://app.example.test/x/pwd=dummy-value",
		`<base href="https://evil.example.test/">`)})
	if len(entries) != 1 || strings.Contains(entries[0].Template, "dummy-value") ||
		strings.Contains(entries[0].Detail(), "dummy-value") ||
		!strings.Contains(entries[0].Template, "pwd={redacted}") {
		t.Fatalf("credential segment leaked: %+v / %q", entries, entries[0].Detail())
	}
	var many []models.Exchange
	for i := 0; i < 70; i++ {
		ex := page("https://app.example.test/page",
			`<base href="https://evil.example.test/">`)
		ex.IdentityLabel = fmt.Sprintf("user%02d", i)
		many = append(many, ex)
	}
	entries = Analyze(many)
	if len(entries) != 1 || len(entries[0].Identities) != 64 {
		t.Fatalf("identities uncapped: %+v", entries)
	}
	e := Entry{Template: "/x/auth=dummy-value", Method: "GET",
		Verdict: VerdictCrossOriginBase, Hits: -1,
		Identities: make([]string, 1000),
		Shapes:     make([]string, 1000),
		Statuses:   make([]int, 1000)}
	for i := range e.Identities {
		e.Identities[i] = "alice"
		e.Shapes[i] = "base:cross-origin"
		e.Statuses[i] = 200
	}
	d := e.Detail()
	if len(d) > 4096 || strings.Contains(d, "dummy-value") ||
		!strings.Contains(d, "0 hit(s)") {
		t.Fatalf("hand-built detail unbounded/leaking: len=%d %.80q", len(d), d)
	}
}
