package similarity

import (
	"strings"
	"testing"
)

// Lane K 2026-12-31, variance refusal probe. The frozen
// baseline judges token-set similarity only: it does not
// refuse low-variance bodies. A generic identical body
// ({"status":"ok"}), a single repeated token at wildly
// different lengths, and an empty pair all score
// similarity 1 and flag "Bypassed!" — pinned here as the
// known triage cost the benchmark measures, with the
// Reason carrying the true similarity, rather than
// silently retuning frozen thresholds. What the baseline
// does refuse: a cross 2xx whose status class differs
// from the owner's never bypasses on similarity alone,
// however identical the bodies.
func TestLaneK20261231LowVarianceBodiesPinned(t *testing.T) {
	generic := Response{Status: 200, Body: `{"status":"ok"}`}
	if r := Flag(generic, generic); r.Verdict != Bypassed || r.Similarity != 1 {
		t.Errorf("generic identical = %+v, want pinned Bypassed! sim 1", r)
	}
	owner := Response{Status: 200, Body: strings.Repeat("alpha ", 1000)}
	cross := Response{Status: 200, Body: "alpha"}
	r := Flag(owner, cross)
	if r.Verdict != Bypassed || r.Similarity != 1 {
		t.Errorf("repeated-token length skew = %+v, want pinned Bypassed! sim 1", r)
	}
	if r.LengthRatio > 0.01 {
		t.Errorf("length ratio = %v, want the true skew reported", r.LengthRatio)
	}
	if !strings.Contains(r.Reason, "similarity") {
		t.Errorf("reason does not carry similarity: %+v", r)
	}
	// Frequency is invisible to the token set: the same
	// set at opposite frequencies is identical.
	owner = Response{Status: 200, Body: strings.Repeat("alpha ", 100) + "beta"}
	cross = Response{Status: 200, Body: "alpha " + strings.Repeat("beta ", 100)}
	if r := Flag(owner, cross); r.Verdict != Bypassed || r.Similarity != 1 {
		t.Errorf("frequency inversion = %+v, want pinned Bypassed! sim 1", r)
	}
}

func TestLaneK20261231StatusClassVarianceRefused(t *testing.T) {
	body := "alpha bravo charlie delta echo foxtrot golf hotel india juliet"
	for _, ownerStatus := range []int{301, 400, 404, 500} {
		r := Flag(Response{Status: ownerStatus, Body: body},
			Response{Status: 200, Body: body})
		if r.Verdict == Bypassed {
			t.Errorf("owner %d cross 200 identical = %+v, want refusal to bypass",
				ownerStatus, r)
		}
	}
	// Positive control: same class, identical body bypasses.
	if r := Flag(Response{Status: 201, Body: body},
		Response{Status: 200, Body: body}); r.Verdict != Bypassed {
		t.Errorf("same-class identical = %+v, want Bypassed!", r)
	}
}
