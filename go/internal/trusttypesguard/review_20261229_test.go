package trusttypesguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: duplicate Content-Type headers combine
// into one unparseable value in a browser, which falls
// back to sniffing (cspguard 2026-12-28b): a JSON first
// header must not suppress a head meta policy on an
// HTML body, nor the absent verdict on a plain page.
func TestReview20261229DuplicateContentTypeSniffs(t *testing.T) {
	dupCT := []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/json"},
		{Name: "content-type", Present: true, Value: "text/html"},
	}
	ex := func(headers []models.HeaderRecord, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/home", Status: 200,
			ResponseHeaders: headers, ResponseBody: body}
	}
	meta := `<html><head><meta http-equiv="Content-Security-Policy" content="trusted-types *"></head><body>x</body></html>`
	entries := Analyze([]models.Exchange{ex(dupCT, meta)})
	if e, ok := verdicts(entries)[VerdictWildcardPolicy]; !ok || !e.Loud {
		t.Errorf("duplicate content-type suppressed meta policy: %+v", entries)
	}
	entries = Analyze([]models.Exchange{ex(dupCT, `<html><body>x</body></html>`)})
	if _, ok := verdicts(entries)[VerdictAbsentOnHTML]; !ok {
		t.Errorf("duplicate content-type suppressed absent verdict: %+v", entries)
	}
	// Controls: one explicit JSON type still suppresses
	// both; ordinary wildcard meta still loud.
	jsonCT := []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/json"}}
	if entries := Analyze([]models.Exchange{ex(jsonCT, meta)}); len(entries) != 0 {
		t.Errorf("single JSON content-type judged: %+v", entries)
	}
	entries = Analyze([]models.Exchange{metaPage("trusted-types *")})
	if e, ok := verdicts(entries)[VerdictWildcardPolicy]; !ok || !e.Loud {
		t.Errorf("ordinary wildcard meta: %+v", entries)
	}
}
