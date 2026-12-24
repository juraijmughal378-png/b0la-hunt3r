package mutation

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Consumer pins for the SwapIDs changed-flag fix (lane
// BX): a hit whose replacement is byte-identical to the
// matched spelling is not a change, and no consumer may
// emit a variant identical to the recorded request —
// replaying it would waste a request and could read as a
// mutated-test signal when nothing was mutated.

func TestMutateIdenticalSpellingEmitsNothing(t *testing.T) {
	// Path "+" is space's query spelling; the other ID
	// is a literal "+", so the path swap changes no byte.
	ex := models.Exchange{Method: "GET", URL: "https://lab.test/+"}
	if got := Mutate(ex, " ", "+"); len(got) != 0 {
		t.Errorf("Mutate identical path spelling = %+v, want none", got)
	}
	// Query "+" really does change (literal plus escapes).
	ex.URL = "https://lab.test/x?id=+"
	got := Mutate(ex, " ", "+")
	if len(got) != 1 || got[0].Kind != KindQuery ||
		got[0].URL != "https://lab.test/x?id=%2B" {
		t.Errorf("Mutate query plus = %+v, want one query swap", got)
	}
}

func TestHeaderProbeRewriteGatedOnRealChange(t *testing.T) {
	ex := models.Exchange{Method: "GET", URL: "https://lab.test/+"}
	for _, e := range HeaderProbePlan(ex, " ", "+") {
		if e.Kind == KindHeaderRewrite {
			t.Errorf("rewrite probe on identical swap: %+v", e)
		}
	}
	ex.URL = "https://lab.test/api/orders/42"
	found := false
	for _, e := range HeaderProbePlan(ex, "42", "99") {
		if e.Kind == KindHeaderRewrite {
			found = true
			if e.Headers["X-Original-URL"] != "/api/orders/99" &&
				e.Headers["X-Rewrite-URL"] != "/api/orders/99" {
				t.Errorf("rewrite probe header = %+v", e.Headers)
			}
		}
	}
	if !found {
		t.Error("real swap produced no rewrite probe")
	}
}

func TestIDSwapAllCountsOnlyRealChanges(t *testing.T) {
	// Two hits, both byte-identical replacements: the
	// all-locations entry would replay the recorded
	// request unchanged.
	ex := models.Exchange{Method: "GET", URL: "https://lab.test/a+b/a+b"}
	if got := byKind(IDSwapVariantPlan(ex, "a b", "a+b"), KindIDSwapAll); len(got) != 0 {
		t.Errorf("identical all-locations entry emitted: %+v", got)
	}
	// One identical hit plus one real swap is a single
	// changed location, which Mutate owns; the
	// all-locations entry must not claim two.
	ex.URL = "https://lab.test/a+b/a%20b"
	if got := byKind(IDSwapVariantPlan(ex, "a b", "a+b"), KindIDSwapAll); len(got) != 0 {
		t.Errorf("one-real-change all-locations entry emitted: %+v", got)
	}
	// Two real changes still emit, counting both.
	ex.URL = "https://lab.test/a%20b/a%20b"
	got := byKind(IDSwapVariantPlan(ex, "a b", "a+b"), KindIDSwapAll)
	if len(got) != 1 || got[0].URL != "https://lab.test/a+b/a+b" {
		t.Errorf("two real changes = %+v, want one all-locations entry", got)
	}
}
