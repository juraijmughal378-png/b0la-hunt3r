package cachepoison

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-25 guard sample 3: cross-origin aggregation,
// mathematical-letter disguises, unbounded Detail.
func TestGuardSample3CrossOriginDisguise20261225(t *testing.T) {
	req := []models.HeaderRecord{{Name: "x-forwarded-host", Present: true}}
	resp := []models.HeaderRecord{{Name: "cache-control", Present: true,
		Value: "public, max-age=60"}}
	ex := func(id, url, body string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: "GET", URL: url,
			Status: 200, RequestHeaders: req, ResponseHeaders: resp,
			ResponseBody: body}
	}
	// Same path on two origins: foreign-host counts and
	// identities stay per origin (2 verdicts x 2 origins).
	entries := Analyze([]models.Exchange{
		ex("alice", "https://a.test/page", `<a href="https://cdn1.test/x">`),
		ex("bob", "https://b.test/page", `<a href="https://cdn2.test/x">`),
	})
	if len(entries) != 4 {
		t.Fatalf("cross-origin merge: %+v", entries)
	}
	for _, e := range entries {
		if len(e.Identities) != 1 || e.ForeignHosts > 1 {
			t.Errorf("pooled across origins: %+v", e)
		}
	}
	// Math-bold "GET" is judged; math-bold credential
	// label never prints.
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice",
		Method: "\U0001d406\U0001d404\U0001d413", URL: "https://a.test/page",
		Status: 200, RequestHeaders: req, ResponseHeaders: resp}})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnkeyedCacheable {
		t.Errorf("math-bold GET evaded judgement: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("\U0001d420\U0001d421\U0001d429_abcdefghij", "https://a.test/page", "")})
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Identities[0], "{redacted}~") ||
		strings.Contains(entries[0].Detail(), "abcdefghij") {
		t.Errorf("math-bold secret label leaked: %+v", entries)
	}
	// Hand-built Detail: capped, de-duplicated, clamped.
	ids := make([]string, 500)
	for i := range ids {
		ids[i] = "id"
	}
	detail := Entry{Verdict: VerdictForeignHost, Hits: -2,
		ForeignHosts: -1, Identities: ids}.Detail()
	if strings.Contains(detail, "-2 hit") || strings.Contains(detail, "-1 distinct") ||
		len(detail) > 400 {
		t.Errorf("unbounded/negative Detail: %q", detail)
	}
}
