package autorizeimport

import (
	"encoding/json"
	"strings"
	"testing"
)

// Third pass 2026-12-29c: hand-built scores listed the
// same class twice in Markdown (exact and case-folded),
// marshalled duplicate class/sensitivity rows, and
// marshalled missing/extra ID lists beside counts that
// disagreed with the list length.
func TestHandBuiltDuplicateRowsAndIDCounts20261229c(t *testing.T) {
	s := BenchmarkScore{ByClass: []ClassScore{
		{Class: "read"}, {Class: "read"}, {Class: "READ"}, {Class: "write"},
	}}
	md := s.Markdown()
	if strings.Count(md, "| read |") != 1 || strings.Count(md, "| READ |") != 0 ||
		strings.Count(md, "| write |") != 1 {
		t.Errorf("duplicate class rows rendered:\n%s", md)
	}
	for name, bad := range map[string]BenchmarkScore{
		"duplicate class":       {ByClass: []ClassScore{{Class: "read"}, {Class: "READ"}}},
		"duplicate sensitivity": {UncertainSensitivity: []UncertainSensitivity{{Treatment: "excluded"}, {Treatment: "excluded"}}},
		"missing count vs IDs":  {MissingIDs: []string{"a", "b"}},
		"extra count vs IDs":    {ExtraIDs: []string{"x"}},
	} {
		if _, err := json.Marshal(bad); err == nil {
			t.Errorf("%s marshalled", name)
		}
	}
	// Controls: a scored result still renders/marshals, and
	// consistent ID lists marshal.
	sc, err := ScoreVerdicts(
		Result{Verdicts: []Verdict{{CaseID: "c1", Label: Positive}}},
		[]GroundTruth{{CaseID: "c1", Vulnerable: true}, {CaseID: "c2", Vulnerable: false}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(sc); err != nil {
		t.Errorf("control score no longer marshals: %v", err)
	}
	ok := BenchmarkScore{Extra: 1, ExtraIDs: []string{"x"}}
	ok.Missing, ok.MissingIDs = 1, []string{"a"}
	if _, err := json.Marshal(ok); err != nil {
		t.Errorf("consistent ID lists refused: %v", err)
	}
}
