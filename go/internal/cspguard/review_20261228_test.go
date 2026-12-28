package cspguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave G audit: credential-shaped template
// and identity leakage parity. (Checked and NOT changed:
// 'strict-dynamic' beside unsafe-inline/wildcard/data:
// stays loud — the shape flags may come from
// script-src-attr/-elem, where strict-dynamic in
// script-src does not supersede them; pinned by
// TestCoverageStrongShapeBlockers.)
func TestReview20261228(t *testing.T) {
	htmlCT := models.HeaderRecord{Name: "content-type", Present: true, Value: "text/html"}
	ex := func(shape models.CSPShape) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: "https://a.test/dash", Status: 200,
			ResponseHeaders: []models.HeaderRecord{htmlCT,
				{Name: "content-security-policy", Present: true, CSP: &shape}},
			ResponseBody: "<html></html>"}
	}
	verdicts := func(entries []Entry) map[string]bool {
		out := map[string]bool{}
		for _, e := range entries {
			out[e.Verdict] = true
			if e.Loud {
				out["loud"] = true
			}
		}
		return out
	}
	strict := models.CSPShape{
		ScriptUnsafeInline: true, ScriptWildcard: true,
		ScriptDataBlob: true, ScriptStrictDynamic: true,
		ObjectSrcNone: true, BaseURISet: true, FrameAncestorsSet: true}
	if v := verdicts(Analyze([]models.Exchange{ex(strict)})); !v[VerdictScriptUnsafeInline] ||
		!v[VerdictScriptWildcard] || !v[VerdictScriptDataBlob] ||
		v[VerdictStrongShape] {
		t.Errorf("strict-dynamic beside unsafe sources not loud: %+v", v)
	}
	// Compound credential names and user:password-shaped
	// segments must not print their value half; a
	// credential-prefixed identity must not print either.
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "token-abcdefghij", Method: "GET", Status: 200,
		URL:             "https://a.test/client_secret=huntersecret/alice:huntersecret",
		ResponseHeaders: []models.HeaderRecord{htmlCT},
		ResponseBody:    "<html></html>"}})
	if len(entries) != 1 || strings.Contains(entries[0].Template, "huntersecret") ||
		strings.Contains(strings.Join(entries[0].Identities, ","), "abcdefghij") ||
		strings.Contains(entries[0].Detail(), "huntersecret") ||
		strings.Contains(entries[0].Detail(), "abcdefghij") {
		t.Errorf("credential segment/identity leaked: %+v", entries)
	}
	// Controls: ordinary route words survive.
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:             "https://a.test/en:us/monkey=banana/password-reset",
		ResponseHeaders: []models.HeaderRecord{htmlCT},
		ResponseBody:    "<html></html>"}})
	if len(entries) != 1 ||
		entries[0].Template != "/en:us/monkey=banana/password-reset" {
		t.Errorf("ordinary route redacted: %+v", entries)
	}
}
