package verdictbench

import (
	"strings"
	"testing"
)

// Third pass 2026-12-29c: Text deduped sensitivity rows
// but printed duplicate case rows twice and counted them
// as distinct corpus cases, although Run refuses
// duplicate case IDs outright.
func TestHandBuiltReportDuplicateCases20261229c(t *testing.T) {
	r := Report{
		CorpusSize: 2, VulnerableCount: 1, Iterations: 1,
		Cases: []CaseResult{
			{ID: "dup-case", Vulnerable: true},
			{ID: "dup-case", Vulnerable: true},
			{ID: "other-case", Vulnerable: false},
		},
	}
	text := r.Text()
	if strings.Count(text, "dup-case") != 1 {
		t.Errorf("duplicate case row printed twice:\n%s", text)
	}
	if !strings.Contains(text, "cases: 2 (1 ground-truth vulnerable") {
		t.Errorf("corpus counts duplicates as distinct cases:\n%s", text)
	}
	// Control: distinct cases render unchanged.
	r.Cases = r.Cases[1:]
	r.CorpusSize, r.VulnerableCount = 2, 1
	text = r.Text()
	if !strings.Contains(text, "cases: 2 (1 ground-truth vulnerable") ||
		strings.Count(text, "dup-case") != 1 {
		t.Errorf("control report changed:\n%s", text)
	}
}
