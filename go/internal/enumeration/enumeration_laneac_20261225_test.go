package enumeration

import (
	"strings"
	"testing"
)

// Lane AC 2026-12-25: Detail must not assert a walk/spread
// shape the entry's own counts do not support.
func TestLaneACDetailEvidenceGuards(t *testing.T) {
	for _, e := range []Entry{
		{Identity: "alice", Family: "/api/users/{id}", DistinctIDs: 2, LongestRun: 2, Verdict: VerdictWalk},
		{Identity: "alice", Family: "/api/users/{id}", DistinctIDs: -3, Verdict: VerdictSpread},
		{Identity: "alice", Family: "/api/users/{id}", DistinctIDs: 9, LongestRun: 2, MonotonicSteps: 1, Verdict: VerdictWalk},
	} {
		d := e.Detail()
		if strings.Contains(d, "walk shape") || strings.Contains(d, "without a sequential shape") ||
			strings.Contains(d, "-3 distinct") {
			t.Fatalf("Detail asserted unsupported shape for %+v: %q", e, d)
		}
	}
}
