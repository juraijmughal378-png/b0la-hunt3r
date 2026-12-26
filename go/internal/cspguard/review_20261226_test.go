package cspguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-26 adversarial review: cross-origin pooling,
// disguised labels, secret/ID leakage, count inflation.
func TestReview20261226(t *testing.T) {
	unsafe := models.CSPShape{ScriptUnsafeInline: true}
	htmlCT := models.HeaderRecord{Name: "content-type", Present: true, Value: "text/html"}
	ex := func(id, url string, headers []models.HeaderRecord) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: "GET", URL: url, Status: 200,
			ResponseHeaders: headers, ResponseBody: "<html></html>"}
	}
	verdicts := func(entries []Entry) map[string]bool {
		out := map[string]bool{}
		for _, e := range entries {
			out[e.Verdict] = true
		}
		return out
	}
	// Homograph / math-letter hosts are different origins.
	for _, twin := range []string{"https://\u0430.test/dash", "https://\U0001d41a.test/dash"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "https://a.test/dash", []models.HeaderRecord{htmlCT}),
			ex("bob", twin, []models.HeaderRecord{htmlCT})})
		if len(entries) != 2 {
			t.Fatalf("host twin %q pooled: %+v", twin, entries)
		}
		for _, e := range entries {
			if len(e.Identities) != 1 || e.Hits != 1 {
				t.Errorf("host twin %q pooled identities/hits: %+v", twin, e)
			}
		}
	}
	// Percent-encoded hosts are distinct origins with real
	// templates, not one pooled "/" entry.
	entries := Analyze([]models.Exchange{
		ex("alice", "https://%61.test/dash", []models.HeaderRecord{htmlCT}),
		ex("bob", "https://%62.test/dash", []models.HeaderRecord{htmlCT})})
	if len(entries) != 2 {
		t.Fatalf("percent-host origins pooled: %+v", entries)
	}
	for _, e := range entries {
		if e.Template != "/dash" || len(e.Identities) != 1 {
			t.Errorf("percent-host entry pooled/mistemplated: %+v", e)
		}
	}
	// Positive controls: inet_aton and punycode/unicode
	// spellings are one origin and group.
	for _, pair := range [][2]string{
		{"https://127.1/dash", "https://127.0.0.1/dash"},
		{"https://xn--bcher-kva.test/dash", "https://bücher.test/dash"},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", pair[0], []models.HeaderRecord{htmlCT}),
			ex("bob", pair[1], []models.HeaderRecord{htmlCT})})
		if len(entries) != 1 || entries[0].Hits != 2 || len(entries[0].Identities) != 2 {
			t.Errorf("same origin %q/%q split: %+v", pair[0], pair[1], entries)
		}
	}
	// Identity disguise/leakage: small-cap twin is alice, a
	// comma cannot forge a list, no-dot email and provider
	// secrets never print.
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/dash", []models.HeaderRecord{htmlCT}),
		ex("\u1d00\u029f\u026a\u1d04\u1d07", "https://a.test/dash", []models.HeaderRecord{htmlCT})})
	if len(entries) != 1 || len(entries[0].Identities) != 1 {
		t.Errorf("small-cap twin split identity: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice, bob", "https://a.test/dash", []models.HeaderRecord{htmlCT})})
	if len(entries) != 1 || strings.Contains(entries[0].Identities[0], ",") {
		t.Errorf("comma label forges identity list: %+v", entries)
	}
	for _, secret := range []string{
		"alice@intranet", "whsec_abcdefghij", "sk_live_abcdefghij",
	} {
		entries := Analyze([]models.Exchange{
			ex(secret, "https://a.test/dash", []models.HeaderRecord{htmlCT})})
		if len(entries) != 1 || !strings.HasPrefix(entries[0].Identities[0], "{redacted}~") ||
			strings.Contains(entries[0].Detail(), "abcdefghij") ||
			strings.Contains(entries[0].Detail(), "alice@intranet") {
			t.Errorf("secret/email label %q leaked: %+v", secret, entries)
		}
	}
	// Recorder-drift CSP header names still judge the
	// shape instead of inventing a missing policy
	// (cookieprefix header-drift parity). Underscore stays
	// a different header (negative control).
	for _, name := range []string{
		"content\u2010security\u2010policy",
		"\uff43ontent-security-policy",
		"\U0001d41c\U0001d428\U0001d427\U0001d42d\U0001d41e\U0001d427\U0001d42d-security-policy",
		"content security policy",
		"content-security-policy:",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "https://a.test/dash",
			[]models.HeaderRecord{htmlCT, {Name: name, Present: true, CSP: &unsafe}})})
		if !verdicts(entries)[VerdictScriptUnsafeInline] ||
			verdicts(entries)[VerdictMissingOnHTML] {
			t.Errorf("disguised CSP header %q evaded: %+v", name, entries)
		}
	}
	entries = Analyze([]models.Exchange{ex("alice", "https://a.test/dash",
		[]models.HeaderRecord{htmlCT,
			{Name: "content_security_policy", Present: true, CSP: &unsafe}})})
	if !verdicts(entries)[VerdictMissingOnHTML] {
		t.Errorf("underscore header posed as CSP: %+v", entries)
	}
	entries = Analyze([]models.Exchange{ex("alice", "https://a.test/dash",
		[]models.HeaderRecord{htmlCT,
			{Name: "content\u2010security\u2010policy\u2010report\u2010only", Present: true}})})
	if !verdicts(entries)[VerdictReportOnlyOnly] {
		t.Errorf("disguised report-only header evaded: %+v", entries)
	}
	// Duplicate CSP headers in one exchange count once.
	entries = Analyze([]models.Exchange{ex("alice", "https://a.test/dash",
		[]models.HeaderRecord{htmlCT,
			{Name: "content-security-policy", Present: true, CSP: &unsafe},
			{Name: "content-security-policy", Present: true, CSP: &unsafe}})})
	for _, e := range entries {
		if e.Hits != 1 {
			t.Errorf("duplicate CSP headers inflated hits: %+v", e)
		}
	}
	// A disguised content-type label/value still says JSON,
	// so meta markup in the body is data, not a policy.
	meta := `<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">`
	for _, hdr := range []models.HeaderRecord{
		{Name: "content\u2010type", Present: true, Value: "application/json"},
		{Name: "content-type", Present: true, Value: "\uff41pplication/json"},
	} {
		entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			URL: "https://a.test/api", Status: 200,
			ResponseHeaders: []models.HeaderRecord{hdr}, ResponseBody: meta}})
		if len(entries) != 0 {
			t.Errorf("disguised content-type %q/%q let meta pose as policy: %+v",
				hdr.Name, hdr.Value, entries)
		}
	}
	// Negative control: a unicode-hyphen meta http-equiv
	// value is not a policy a browser enforces, so the
	// missing-policy signal still fires.
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		URL: "https://a.test/dash", Status: 200,
		ResponseHeaders: []models.HeaderRecord{htmlCT},
		ResponseBody: "<html><head><meta http-equiv=\"Content\u2010Security\u2010Policy\" " +
			"content=\"script-src 'unsafe-inline'\"></head></html>"}})
	if !verdicts(entries)[VerdictMissingOnHTML] {
		t.Errorf("unicode-hyphen meta equiv posed as policy: %+v", entries)
	}
	// Template leakage: no-dot email, provider-secret and
	// credential-prefixed segments never print; an ordinary
	// route word survives.
	for seg, leak := range map[string]string{
		"alice@intranet":   "alice@intranet",
		"whsec_abcdefghij": "abcdefghij",
		"token-abcdefghij": "abcdefghij",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "https://a.test/users/"+seg, []models.HeaderRecord{htmlCT})})
		if len(entries) != 1 || strings.Contains(entries[0].Template, leak) {
			t.Errorf("segment %q leaked %q: %+v", seg, leak, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "https://a.test/password-reset", []models.HeaderRecord{htmlCT})})
	if len(entries) != 1 || !strings.Contains(entries[0].Template, "password-reset") {
		t.Errorf("ordinary route redacted: %+v", entries)
	}
}
