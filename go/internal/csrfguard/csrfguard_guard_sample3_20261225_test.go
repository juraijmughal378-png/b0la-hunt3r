package csrfguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-25 guard sample 3: mathematical-letter
// disguises, identity case twins, and unbounded
// hand-built Detail lines.
func TestGuardSample3DisguiseCaseDetail20261225(t *testing.T) {
	cookie := []models.HeaderRecord{{Name: "cookie", Present: true}}
	ex := func(id, method string, headers []models.HeaderRecord) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method,
			URL: "https://a.test/transfer", Status: 200, RequestHeaders: headers}
	}
	// Case twins are one identity (sibling-module parity).
	entries := Analyze([]models.Exchange{
		ex("Alice", "POST", cookie), ex("alice", "POST", cookie)})
	if len(entries) != 1 || len(entries[0].Identities) != 1 ||
		entries[0].Identities[0] != "alice" {
		t.Errorf("case twins split identity: %+v", entries)
	}
	// Math-bold "POST" is state-changing.
	entries = Analyze([]models.Exchange{
		ex("alice", "\U0001d40f\U0001d40e\U0001d412\U0001d413", cookie)})
	if len(entries) != 1 || entries[0].Verdict != VerdictNoDefence {
		t.Errorf("math-bold POST evaded judgement: %+v", entries)
	}
	// Math-bold "x-csrf-token" header is a token defence,
	// not a loud no-defence signal.
	entries = Analyze([]models.Exchange{ex("alice", "POST",
		[]models.HeaderRecord{{Name: "cookie", Present: true},
			{Name: "\U0001d431-\U0001d41c\U0001d412\U0001d42b\U0001d41f-\U0001d42d\U0001d428\U0001d424\U0001d41e\U0001d427", Present: true}})})
	if len(entries) != 1 || entries[0].Verdict != VerdictDefence {
		t.Errorf("math-bold token header judged no defence: %+v", entries)
	}
	// Math-bold credential label never prints.
	entries = Analyze([]models.Exchange{
		ex("\U0001d420\U0001d421\U0001d429_abcdefghij", "POST", cookie)})
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Identities[0], "{redacted}~") ||
		strings.Contains(entries[0].Detail(), "abcdefghij") {
		t.Errorf("math-bold secret label leaked: %+v", entries)
	}
	// Hand-built Detail: capped, de-duplicated, clamped.
	ids := make([]string, 500)
	for i := range ids {
		ids[i] = "id"
	}
	detail := Entry{Verdict: VerdictWeakCookie, Hits: -5, Identities: ids,
		WeakShapes: []string{WeakInvalid, WeakInvalid},
		Defences:   []string{DefenceOrigin, DefenceOrigin}}.Detail()
	if strings.Contains(detail, "-5 hit") || len(detail) > 600 ||
		strings.Count(detail, "invalid SameSite") != 1 ||
		strings.Count(detail, "origin") != 1 {
		t.Errorf("unbounded/negative Detail: %q", detail)
	}
}
