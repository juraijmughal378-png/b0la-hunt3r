package cspguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-25 guard sample 3: cross-origin aggregation,
// mathematical-letter disguises, unbounded Detail.
func TestGuardSample3CrossOriginDisguise20261225(t *testing.T) {
	html := []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html"}}
	ex := func(id, url string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: "GET", URL: url,
			Status: 200, ResponseHeaders: html, ResponseBody: "<html></html>"}
	}
	// Same path, three origins: three entries, identities
	// and hits never pooled across origins. A default-port
	// spelling of the first origin still groups with it.
	entries := Analyze([]models.Exchange{
		ex("alice", "https://a.test/dash"),
		ex("alice", "https://a.test:443/dash"),
		ex("bob", "https://b.test/dash"),
		ex("carol", "http://a.test/dash"),
	})
	if len(entries) != 3 {
		t.Fatalf("cross-origin merge: %+v", entries)
	}
	for _, e := range entries {
		if len(e.Identities) != 1 {
			t.Errorf("identities pooled across origins: %+v", e)
		}
	}
	// Math-bold credential label never prints; math-bold
	// "GET" is GET, not {redacted}.
	entries = Analyze([]models.Exchange{
		ex("\U0001d420\U0001d421\U0001d429_abcdefghij", "https://a.test/dash")})
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Identities[0], "{redacted}~") ||
		strings.Contains(entries[0].Detail(), "abcdefghij") {
		t.Errorf("math-bold secret label leaked: %+v", entries)
	}
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice",
		Method: "\U0001d406\U0001d404\U0001d413", URL: "https://a.test/dash",
		Status: 200, ResponseHeaders: html, ResponseBody: "<html>"}})
	if len(entries) != 1 || entries[0].Method != "GET" {
		t.Errorf("math-bold GET split/redacted: %+v", entries)
	}
	// Hand-built Detail: capped and clamped.
	ids := make([]string, 500)
	for i := range ids {
		ids[i] = "id"
	}
	detail := Entry{Verdict: VerdictMissingOnHTML, Hits: -3,
		Identities: ids, Statuses: make([]int, 500)}.Detail()
	if strings.Contains(detail, "-3 hit") || len(detail) > 800 {
		t.Errorf("unbounded/negative Detail: %q", detail)
	}
}
