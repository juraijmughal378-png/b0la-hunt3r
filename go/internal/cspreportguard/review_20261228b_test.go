package cspreportguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave AM second pass: surplus-slash
// protocol-relative endpoints, loopback origin
// collapse, duplicate reporting/Content-Type headers,
// compound credential prefixes, self-closing
// root-element sniffing, and unbounded Detail.
func TestReview20261228b(t *testing.T) {
	ex := func(id, url string, headers []models.HeaderRecord, body string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: "GET", URL: url,
			Status: 200, ResponseHeaders: headers, ResponseBody: body}
	}
	meta := func(policy string) string {
		return `<html><head><meta http-equiv="Content-Security-Policy" content="` +
			policy + `"></head></html>`
	}

	// Surplus slashes after the protocol-relative marker
	// are ignored by the browser authority parser:
	// ///host and /\/host are //host, not unparseable.
	for _, tc := range []struct{ page, policy, want string }{
		{"https://a.test/dash", "report-uri ///attacker.test/r", VerdictCrossOriginEndpoint},
		{"https://a.test/dash", "report-uri ////attacker.test/r", VerdictCrossOriginEndpoint},
		{"https://a.test/dash", `report-uri /\/attacker.test/r`, VerdictCrossOriginEndpoint},
		{"http://a.test/dash", "report-uri ///attacker.test/r", VerdictHTTPEndpoint},
		{"https://a.test/dash", "report-uri ///a.test/r", VerdictSameOriginEndpoint},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", tc.page, nil, meta(tc.policy))})
		if len(entries) != 1 || entries[0].Verdict != tc.want {
			t.Errorf("%q on %q: %+v, want %s", tc.policy, tc.page, entries, tc.want)
		}
	}

	// localhost, 127.0.0.1 and 127.0.0.2 are different
	// origins: they must not pool hits/identities, and
	// an endpoint on one is cross-origin from another
	// (127.1 still folds onto 127.0.0.1).
	present := []models.HeaderRecord{{Name: "reporting-endpoints", Present: true}}
	entries := Analyze([]models.Exchange{
		ex("alice", "https://localhost/dash", present, "<html></html>"),
		ex("bob", "https://127.0.0.1/dash", present, "<html></html>"),
		ex("carol", "https://127.0.0.2/dash", present, "<html></html>")})
	if len(entries) != 3 {
		t.Errorf("loopback origins pooled: %+v", entries)
	}
	for _, e := range entries {
		if e.Hits != 1 || len(e.Identities) != 1 {
			t.Errorf("loopback hits/identities pooled: %+v", e)
		}
	}
	for _, tc := range []struct{ page, policy, want string }{
		{"https://127.0.0.1/dash", "report-uri https://localhost/r", VerdictCrossOriginEndpoint},
		{"https://127.0.0.1/dash", "report-uri https://127.0.0.2/r", VerdictCrossOriginEndpoint},
		{"https://127.0.0.1/dash", "report-uri https://127.1/r", VerdictSameOriginEndpoint},
		{"https://localhost/dash", "report-uri https://localhost./r", VerdictSameOriginEndpoint},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", tc.page, nil, meta(tc.policy))})
		if len(entries) != 1 || entries[0].Verdict != tc.want {
			t.Errorf("%q on %q: %+v, want %s", tc.policy, tc.page, entries, tc.want)
		}
	}
	// Control: http to any loopback spelling stays quiet.
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/dash", nil,
			meta("report-uri http://127.0.0.2/r"))})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPLoopbackEndpoint ||
		entries[0].Loud {
		t.Errorf("http loopback endpoint loud/misjudged: %+v", entries)
	}

	// Duplicate Reporting-Endpoints headers combine as
	// one structured-fields dictionary (last key wins):
	// an overridden http endpoint is not fetched and
	// must not stay loud; distinct keys across headers
	// both count.
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/dash", []models.HeaderRecord{
			{Name: "reporting-endpoints", Present: true,
				Value: `default="http://attacker.test/r"`},
			{Name: "reporting-endpoints", Present: true,
				Value: `default="https://a.test/r"`},
		}, "<html></html>")})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginEndpoint {
		t.Errorf("overridden reporting endpoint judged: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/dash", []models.HeaderRecord{
			{Name: "reporting-endpoints", Present: true,
				Value: `a="https://a.test/r"`},
			{Name: "reporting-endpoints", Present: true,
				Value: `b="http://attacker.test/r"`},
		}, "<html></html>")})
	foundLoud := false
	for _, e := range entries {
		if e.Verdict == VerdictHTTPEndpoint && e.Loud {
			foundLoud = true
		}
	}
	if !foundLoud {
		t.Errorf("distinct-key duplicate reporting headers lost endpoint: %+v", entries)
	}

	// Duplicate Content-Type headers combine into an
	// unparseable value and browsers sniff: a JSON first
	// header must not suppress a meta policy on an HTML
	// body. One explicit JSON type still suppresses.
	dupCT := []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/json"},
		{Name: "content-type", Present: true, Value: "text/html"}}
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/dash", dupCT,
			meta("report-uri http://attacker.test/r"))})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPEndpoint {
		t.Errorf("duplicate content-type suppressed meta policy: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/dash",
			[]models.HeaderRecord{{Name: "content-type", Present: true,
				Value: "application/json"}},
			meta("report-uri http://attacker.test/r"))})
	if len(entries) != 0 {
		t.Errorf("single JSON content-type judged: %+v", entries)
	}

	// Compound credential prefixes and credential-name-
	// then-value identities/segments must not print.
	for _, id := range []string{
		"access-token-abcdefghij", "client_secret-abcdefghij",
		"token abcdefghij", "password: huntersecret",
	} {
		entries := Analyze([]models.Exchange{
			ex(id, "https://a.test/dash", present, "<html></html>")})
		if len(entries) != 1 ||
			strings.Contains(strings.Join(entries[0].Identities, ","), "abcdefghij") ||
			strings.Contains(entries[0].Detail(), "huntersecret") {
			t.Errorf("compound credential identity %q leaked: %+v", id, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		ex("token manager", "https://a.test/access-token-abcdefghij",
			present, "<html></html>")})
	if len(entries) != 1 ||
		strings.Contains(entries[0].Template, "abcdefghij") {
		t.Errorf("compound credential segment leaked: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("token manager", "https://a.test/access-token-refresh",
			present, "<html></html>")})
	if len(entries) != 1 || entries[0].Template != "/access-token-refresh" ||
		len(entries[0].Identities) != 1 ||
		entries[0].Identities[0] != "token manager" {
		t.Errorf("ordinary route/identity redacted: %+v", entries)
	}

	// Self-closing root/head/body spellings sniff as a
	// page when headers were not captured.
	for _, body := range []string{"<body/>hello", "<html/>hello", "<head/>hello"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "https://a.test/dash", nil, body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable {
			t.Errorf("self-closing root %q evaded unjudgeable: %+v", body, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/dash", nil, "<htmlx/>hello")})
	if len(entries) != 0 {
		t.Errorf("lookalike root element judged a page: %+v", entries)
	}

	// A hand-built template cannot mint an unbounded
	// Detail line.
	big := Entry{Template: strings.Repeat("/dash", 2000), Method: "GET",
		Verdict: VerdictReportingHeaderPresent, Hits: 1}
	if d := big.Detail(); len(d) > 1500 {
		t.Errorf("hand-built Detail unbounded: %d chars", len(d))
	}
}
