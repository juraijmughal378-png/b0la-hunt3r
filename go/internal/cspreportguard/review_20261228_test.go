package cspreportguard

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave G audit: this package missed the
// 2026-12-25/26 sibling sweeps — cross-origin pooling,
// header-name drift, and secret/identity leakage parity.
func TestReview20261228(t *testing.T) {
	present := func(name string) []models.HeaderRecord {
		return []models.HeaderRecord{{Name: name, Present: true}}
	}
	ex := func(id, url string, headers []models.HeaderRecord) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: "GET", URL: url,
			Status: 200, ResponseHeaders: headers, ResponseBody: "<html></html>"}
	}
	// Same path on different origins must not pool hits
	// or identities into one entry.
	entries := Analyze([]models.Exchange{
		ex("alice", "https://a.test/dash", present("reporting-endpoints")),
		ex("bob", "https://b.test/dash", present("reporting-endpoints"))})
	if len(entries) != 2 {
		t.Errorf("cross-origin entries pooled: %+v", entries)
	}
	for _, e := range entries {
		if e.Hits != 1 || len(e.Identities) != 1 {
			t.Errorf("cross-origin hits/identities pooled: %+v", e)
		}
	}
	// Controls: punycode/unicode and default-port
	// spellings of one origin still group.
	for _, pair := range [][2]string{
		{"https://xn--bcher-kva.test/dash", "https://bücher.test/dash"},
		{"https://a.test/dash", "https://a.test:443/dash"},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", pair[0], present("reporting-endpoints")),
			ex("bob", pair[1], present("reporting-endpoints"))})
		if len(entries) != 1 || entries[0].Hits != 2 || len(entries[0].Identities) != 2 {
			t.Errorf("same origin %q/%q split: %+v", pair[0], pair[1], entries)
		}
	}
	// Recorder-drift header names (unicode hyphens,
	// fullwidth, spaces) still judge; underscore stays a
	// different header.
	for _, name := range []string{
		"reporting\u2010endpoints", "ｒeporting-endpoints",
		"reporting endpoints",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "https://a.test/dash", present(name))})
		if len(entries) != 1 || entries[0].Verdict != VerdictReportingHeaderPresent {
			t.Errorf("disguised reporting header %q evaded: %+v", name, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/dash", present("content\u2010security\u2010policy"))})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable {
		t.Errorf("disguised CSP header evaded: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/dash", present("reporting_endpoints"))})
	if len(entries) != 0 {
		t.Errorf("underscore header posed as reporting header: %+v", entries)
	}
	// Secret/email/credential-prefixed identities, a
	// comma-forged identity list, and credential-shaped
	// template segments must not print.
	for _, id := range []string{
		"whsec_abcdefghij", "alice@intranet", "token-abcdefghij",
	} {
		entries := Analyze([]models.Exchange{
			ex(id, "https://a.test/dash", present("reporting-endpoints"))})
		if len(entries) != 1 ||
			strings.Contains(strings.Join(entries[0].Identities, ","), "abcdefghij") ||
			strings.Contains(entries[0].Detail(), "alice@intranet") {
			t.Errorf("secret/email identity %q leaked: %+v", id, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		ex("alice, bob", "https://a.test/dash", present("reporting-endpoints"))})
	if len(entries) != 1 || strings.Contains(entries[0].Identities[0], ",") {
		t.Errorf("comma label forges identity list: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/client_secret=huntersecret/alice:huntersecret/token-abcdefghij",
			present("reporting-endpoints"))})
	if len(entries) != 1 || strings.Contains(entries[0].Template, "huntersecret") ||
		strings.Contains(entries[0].Template, "abcdefghij") {
		t.Errorf("credential template segment leaked: %+v", entries)
	}
	// Controls: ordinary route words survive.
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/en:us/monkey=banana/password-reset",
			present("reporting-endpoints"))})
	if len(entries) != 1 ||
		entries[0].Template != "/en:us/monkey=banana/password-reset" {
		t.Errorf("ordinary route redacted: %+v", entries)
	}
	// A percent-encoded page host is the host a browser
	// resolves, not a skipped exchange; a punycode
	// endpoint on the unicode spelling of the page host
	// is same-origin, not cross-origin.
	entries = Analyze([]models.Exchange{
		ex("alice", "https://%61.test/dash", present("reporting-endpoints"))})
	if len(entries) != 1 || entries[0].Template != "/dash" {
		t.Errorf("percent-host page skipped/mistemplated: %+v", entries)
	}
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://bücher.test/dash",
		ResponseBody: `<html><head><meta http-equiv="Content-Security-Policy" ` +
			`content="report-uri https://xn--bcher-kva.test/r"></head></html>`}})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginEndpoint {
		t.Errorf("punycode endpoint split from unicode page host: %+v", entries)
	}
	// A hand-built entry cannot mint an unbounded or
	// negative Detail line.
	big := Entry{Template: "/dash", Method: "GET",
		Verdict: VerdictReportingHeaderPresent, Hits: -5}
	for i := 0; i < 200; i++ {
		big.Identities = append(big.Identities, fmt.Sprintf("user%d", i))
		big.Shapes = append(big.Shapes, fmt.Sprintf("header:x%d:present-redacted", i))
		big.Statuses = append(big.Statuses, 200+i)
	}
	if d := big.Detail(); len(d) > 3000 || strings.Contains(d, "-5 hit") {
		t.Errorf("hand-built Detail unbounded/negative: %d chars", len(d))
	}
}
