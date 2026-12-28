package chainleak

import (
	"strings"
	"testing"
)

// Review 2026-12-28 wave E: a hand-built entry with no
// uses, or the same identity on both sides, must not
// claim a cross-identity chained disclosure.
func TestReview20261228DetailEvidenceGuards(t *testing.T) {
	for _, e := range []Entry{
		{SourceIdentity: "alice", UsingIdentity: "bob", Template: "/orders/{id}",
			Field: "order_id", Uses: 0, Verdict: VerdictInconclusive},
		{SourceIdentity: "alice", UsingIdentity: "alice", Template: "/orders/{id}",
			Field: "order_id", Uses: 2, Served: 2, Verdict: VerdictServed},
		// Lookalike spelling of the same identity.
		{SourceIdentity: "alice", UsingIdentity: "\u0430lice", Template: "/orders/{id}",
			Field: "order_id", Uses: 1, Served: 1, Verdict: VerdictServed},
	} {
		d := e.Detail()
		if strings.Contains(d, "never in its own responses") {
			t.Errorf("unsupported entry asserted chain: %q", d)
		}
		if !strings.Contains(d, "use(s)") {
			t.Errorf("guarded Detail lost counts: %q", d)
		}
	}
	// Positive control: a real cross-identity entry keeps
	// the chained-disclosure wording.
	ok := Entry{SourceIdentity: "alice", UsingIdentity: "bob",
		Template: "/orders/{id}", Field: "order_id",
		Uses: 2, Served: 1, Refused: 1, Verdict: VerdictServed}
	if !strings.Contains(ok.Detail(), "never in its own responses") {
		t.Errorf("supported Detail changed: %q", ok.Detail())
	}
}
