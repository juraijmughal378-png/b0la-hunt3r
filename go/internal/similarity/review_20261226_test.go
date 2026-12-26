package similarity

import "testing"

// Wave-8 review (2026-12-26): disguised enforcement text
// and disguised verdict spellings.
// Deny-pattern lookalikes are pinned NOT to match (frozen
// baseline fidelity, wave28/wave25bn) — not a hole. The
// hole was Flagged() on disguised verdict spellings.
func TestReviewIdenticalStillBypassed(t *testing.T) {
	owner := Response{Status: 200, Body: "account balance savings dashboard"}
	if r := Flag(owner, owner); r.Verdict != Bypassed {
		t.Errorf("identical bodies = %v, want Bypassed", r.Verdict)
	}
}

func TestReviewFlaggedDisguisedVerdict(t *testing.T) {
	for _, v := range []Verdict{"Bypassed", "bypassed!", "𝐁ypassed!", "Is enforced"} {
		if !(Result{Verdict: v}).Flagged() {
			t.Errorf("verdict %q not flagged for triage", v)
		}
	}
	for _, v := range []Verdict{NotBypassed, "not bypassed", "𝐍ot bypassed"} {
		if (Result{Verdict: v}).Flagged() {
			t.Errorf("verdict %q flagged, want not flagged", v)
		}
	}
}
