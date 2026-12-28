package corspreflight

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave AM second pass: YAML/TOML line-key
// origin parameters evaded reflection judgement, and
// generic user:password / user=password pairs leaked
// through identity labels and endpoint segments (the
// cookieprefix wave-G colon fix had no corspreflight
// counterpart, and its equals spelling leaked in both).
func TestReview20261228b(t *testing.T) {
	// A YAML mapping is a body shape servers read the
	// origin parameter from exactly as JSON/form/XML.
	for _, body := range []string{
		"origin: https://evil.test\n",
		"cors:\n  origin: \"https://evil.test\"\n",
		"origin = \"https://evil.test\"\n", // TOML
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://a.test/x", RequestBody: body,
			ResponseBody: "see https://evil.test ok"}})
		if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
			t.Errorf("line-key origin evaded reflection check (%q): %+v", body, entries)
		}
	}
	// Controls: a non-origin YAML key, an unreflected
	// YAML origin, and a form body still judge as before.
	for _, tc := range []struct{ body, resp string }{
		{"note: https://evil.test\n", "see https://evil.test ok"},
		{"origin: https://evil.test\n", "nothing echoed"},
		{"note=origin: https://evil.test", "see https://evil.test ok"},
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://a.test/x", RequestBody: tc.body,
			ResponseBody: tc.resp}})
		if len(entries) != 0 {
			t.Errorf("line-key control invented a reflection (%q): %+v", tc.body, entries)
		}
	}
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL: "https://a.test/x", RequestBody: "origin=https://evil.test",
		ResponseBody: "see https://evil.test ok"}})
	if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
		t.Errorf("form origin lost: %+v", entries)
	}
	// Generic credential pairs must not print the value
	// half as an identity or endpoint segment merely
	// because the user half is not a known credential
	// name.
	for _, id := range []string{"alice:huntersecret", "alice=huntersecret"} {
		entries = Analyze([]models.Exchange{{
			IdentityLabel: id, Method: "OPTIONS", Status: 204,
			URL: "https://a.test/alice=huntersecret"}})
		if len(entries) != 1 || strings.Contains(entries[0].Endpoint, "huntersecret") ||
			strings.Contains(strings.Join(entries[0].Identities, ","), "huntersecret") ||
			strings.Contains(entries[0].Detail(), "huntersecret") {
			t.Errorf("user:password pair leaked (%q): %+v", id, entries)
		}
	}
	// Controls: ordinary identities and short pair
	// segments survive.
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "OPTIONS", Status: 204,
		URL: "https://a.test/monkey=banana/lang=english"}})
	if len(entries) != 1 || !strings.Contains(entries[0].Endpoint, "monkey=banana") ||
		!strings.Contains(entries[0].Endpoint, "lang=english") ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Errorf("ordinary identity/segment redacted: %+v", entries)
	}
}
