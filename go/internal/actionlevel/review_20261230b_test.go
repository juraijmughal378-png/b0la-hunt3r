package actionlevel

import (
	"strings"
	"testing"
)

// Review 2026-12-30 second pass (lane CH wave11): GET and
// HEAD are reads, never state-changing coverage. A hand-built
// Family whose only VerbStat is a read must not claim a
// state-changing verb was exercised.
func TestReview20261230bDetailReadVerbNotStateChanging(t *testing.T) {
	for _, verb := range []string{"GET", "HEAD"} {
		f := Family{Template: "/api/docs/{id}", Reads: 1,
			Verdict: VerdictUnexercised,
			Verbs:   []VerbStat{{Verb: verb, Attempts: 1}}}
		d := f.Detail()
		if strings.Contains(d, "state-changing verbs exercised: "+verb) ||
			!strings.Contains(d, "no state-changing verb was ever exercised") {
			t.Fatalf("%s Detail fabricates write coverage: %s", verb, d)
		}
	}
	// Positive control: a real write verb still renders as
	// state-changing coverage, and a read beside it does not.
	f := Family{Template: "/api/docs/{id}", Writes: 1,
		Verdict: VerdictOwnOnly,
		Verbs: []VerbStat{{Verb: "GET", Attempts: 1},
			{Verb: "PUT", Attempts: 1}}}
	if d := f.Detail(); !strings.Contains(d,
		"state-changing verbs exercised: PUT)") {
		t.Fatalf("write coverage suppressed or read included: %s", d)
	}
}
