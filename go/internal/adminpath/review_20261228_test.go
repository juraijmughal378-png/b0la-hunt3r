package adminpath

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave E: Analyze marks a route open
// when a write succeeds even if another request was
// refused (read guarded, write open). Detail must not
// then claim neither success nor refusal was seen.
func TestReview20261228OpenWithRefusalDetail(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "https://app.test/admin/users", Status: 403},
		{IdentityLabel: "alice", Method: "POST", URL: "https://app.test/admin/users", Status: 201},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOpen {
		t.Fatalf("entries = %+v, want one open route", entries)
	}
	d := entries[0].Detail()
	if strings.Contains(d, "neither success nor refusal") ||
		strings.Contains(d, "no refusal ever observed") {
		t.Errorf("Detail contradicts its own counts: %q", d)
	}
	if !strings.Contains(d, "1 success(es)") || !strings.Contains(d, "1 refusal") {
		t.Errorf("Detail must report both outcomes: %q", d)
	}
	// Positive controls: the pure shapes keep their wording.
	open := Route{Template: "/admin", Segment: "admin", Successes: 2,
		Identities: []string{"alice"}, Verdict: VerdictOpen}
	if !strings.Contains(open.Detail(), "no refusal ever observed") {
		t.Errorf("pure open Detail changed: %q", open.Detail())
	}
	unknown := Route{Template: "/admin", Segment: "admin", Verdict: VerdictInconclusive}
	if !strings.Contains(unknown.Detail(), "neither success nor refusal") {
		t.Errorf("inconclusive Detail changed: %q", unknown.Detail())
	}
	// Hand-built open with successes but no identity, or
	// refusals only, must not assert the open claim.
	for _, r := range []Route{
		{Template: "/admin", Segment: "admin", Successes: 1, Verdict: VerdictOpen},
		{Template: "/admin", Segment: "admin", Refusals: 1,
			Identities: []string{"alice"}, Verdict: VerdictOpen},
	} {
		if strings.Contains(r.Detail(), "no evidence of a role check") {
			t.Errorf("unsupported open Detail asserted claim: %q", r.Detail())
		}
	}
}
