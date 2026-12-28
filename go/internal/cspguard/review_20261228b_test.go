package cspguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave AM second pass: compound credential
// prefixes, double-dot origin pooling, self-closing
// root-element sniffing, duplicate Content-Type, and
// unbounded Detail templates.
func TestReview20261228b(t *testing.T) {
	htmlCT := models.HeaderRecord{Name: "content-type", Present: true, Value: "text/html"}
	page := func(id, url string, headers []models.HeaderRecord, body string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: "GET", URL: url,
			Status: 200, ResponseHeaders: headers, ResponseBody: body}
	}

	// A compound credential name glued to a value
	// (access-token-…, client_secret-…) and a credential
	// name followed by its value must not print the
	// value half as route/identity structure.
	for _, seg := range []string{
		"access-token-abcdefghij", "client_secret-abcdefghij",
		"token%20abcdefghij",
	} {
		entries := Analyze([]models.Exchange{
			page("alice", "https://a.test/"+seg,
				[]models.HeaderRecord{htmlCT}, "<html></html>")})
		if len(entries) != 1 ||
			strings.Contains(entries[0].Template, "abcdefghij") ||
			strings.Contains(entries[0].Detail(), "abcdefghij") {
			t.Errorf("compound credential segment %q leaked: %+v", seg, entries)
		}
	}
	for _, id := range []string{
		"access-token-abcdefghij", "client_secret-abcdefghij",
		"token abcdefghij", "password: huntersecret",
	} {
		entries := Analyze([]models.Exchange{
			page(id, "https://a.test/dash",
				[]models.HeaderRecord{htmlCT}, "<html></html>")})
		if len(entries) != 1 ||
			strings.Contains(strings.Join(entries[0].Identities, ","), "abcdefghij") ||
			strings.Contains(entries[0].Detail(), "huntersecret") {
			t.Errorf("compound credential identity %q leaked: %+v", id, entries)
		}
	}
	// Controls: ordinary route words and role labels stay.
	entries := Analyze([]models.Exchange{
		page("token manager", "https://a.test/access-token-refresh/password-reset-confirmation",
			[]models.HeaderRecord{htmlCT}, "<html></html>")})
	if len(entries) != 1 ||
		entries[0].Template != "/access-token-refresh/password-reset-confirmation" ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "token manager" {
		t.Errorf("ordinary route/identity redacted: %+v", entries)
	}

	// A double trailing dot is an invalid host, not the
	// valid host: it must not pool hits/identities with
	// it (one root dot still folds).
	for _, pair := range [][2]string{
		{"https://a.test/dash", "https://a.test../dash"},
		{"https://127.0.0.1/dash", "https://127.0.0.1../dash"},
	} {
		entries := Analyze([]models.Exchange{
			page("alice", pair[0], []models.HeaderRecord{htmlCT}, "<html></html>"),
			page("bob", pair[1], []models.HeaderRecord{htmlCT}, "<html></html>")})
		if len(entries) != 2 {
			t.Errorf("double-dot origin %q pooled with %q: %+v", pair[1], pair[0], entries)
		}
	}
	entries = Analyze([]models.Exchange{
		page("alice", "https://a.test/dash", []models.HeaderRecord{htmlCT}, "<html></html>"),
		page("bob", "https://a.test./dash", []models.HeaderRecord{htmlCT}, "<html></html>")})
	if len(entries) != 1 || entries[0].Hits != 2 || len(entries[0].Identities) != 2 {
		t.Errorf("single root dot split one origin: %+v", entries)
	}

	// A self-closing spelling of the root/head/body
	// element is still that element to a browser; with
	// no Content-Type it sniffs as a page.
	for _, body := range []string{"<body/>hello", "<html/>hello", "<head/>hello"} {
		entries := Analyze([]models.Exchange{
			page("alice", "https://a.test/dash",
				[]models.HeaderRecord{}, body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
			t.Errorf("self-closing root %q evaded missing-CSP: %+v", body, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		page("alice", "https://a.test/dash",
			[]models.HeaderRecord{}, "<htmlx/>hello")})
	if len(entries) != 0 {
		t.Errorf("lookalike root element judged a page: %+v", entries)
	}

	// Duplicate Content-Type headers combine into one
	// unparseable value in a browser, which falls back
	// to sniffing: a JSON first header must not suppress
	// the missing-CSP verdict on an HTML body, and a
	// meta policy beside duplicate types still counts.
	dupCT := []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/json"},
		{Name: "content-type", Present: true, Value: "text/html"}}
	entries = Analyze([]models.Exchange{
		page("alice", "https://a.test/dash", dupCT, "<html></html>")})
	if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
		t.Errorf("duplicate content-type suppressed missing-CSP: %+v", entries)
	}
	meta := `<html><head><meta http-equiv="Content-Security-Policy" ` +
		`content="script-src 'unsafe-inline'"></head></html>`
	entries = Analyze([]models.Exchange{
		page("alice", "https://a.test/dash", dupCT, meta)})
	foundUnsafe := false
	for _, e := range entries {
		if e.Verdict == VerdictScriptUnsafeInline {
			foundUnsafe = true
		}
	}
	if !foundUnsafe {
		t.Errorf("duplicate content-type suppressed meta policy: %+v", entries)
	}
	// Control: one explicit JSON type still suppresses.
	entries = Analyze([]models.Exchange{
		page("alice", "https://a.test/dash",
			[]models.HeaderRecord{{Name: "content-type", Present: true,
				Value: "application/json"}}, meta)})
	if len(entries) != 0 {
		t.Errorf("single JSON content-type judged: %+v", entries)
	}

	// A hand-built (or very long recorded) template
	// cannot mint an unbounded Detail line.
	big := Entry{Template: strings.Repeat("/dash", 2000), Method: "GET",
		Verdict: VerdictMissingOnHTML, Hits: 1}
	if d := big.Detail(); len(d) > 1500 {
		t.Errorf("hand-built Detail unbounded: %d chars", len(d))
	}
}
