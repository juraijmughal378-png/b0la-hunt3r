package clientreport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
)

func coverageFixture() *CoverageSummary {
	return &CoverageSummary{
		Planned: 36, ExecutedRows: 4, Untested: 32,
		CoveragePercent: 11.11111111111111,
		Confirmed:       1, NotConfirmed: 2, Inconclusive: 1,
		UntestedRows: []string{"[P1 delete] DELETE /api/notes/{noteId} owner=bob accessed-as=anon"},
	}
}

func TestCoverageSectionRendersBothFormats(t *testing.T) {
	rep, err := Build(Input{
		Matrix:   []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}},
		Coverage: coverageFixture(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"md": Markdown(rep), "html": HTML(rep)} {
		for _, want := range []string{
			"Permutation coverage (tested vs untested)",
			"Planned cross-identity rows: 36",
			"Untested rows: 32",
			"authenticity is not verified by this report",
			"Plan coverage is not app coverage",
			"DELETE /api/notes/{noteId}",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s missing %q", name, want)
			}
		}
		if strings.Contains(out, "Complete: every planned row") {
			t.Fatalf("%s claims complete at 11%% coverage", name)
		}
	}
}

func TestCoverageInvalidArithmeticRefused(t *testing.T) {
	bad := coverageFixture()
	bad.Untested = 0 // executed+untested != planned; percent lies too
	if _, err := Build(Input{
		Matrix:   []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}},
		Coverage: bad,
	}); err == nil {
		t.Fatal("invalid coverage arithmetic accepted")
	}
	bad = coverageFixture()
	bad.Complete = true
	if _, err := Build(Input{
		Matrix:   []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}},
		Coverage: bad,
	}); err == nil {
		t.Fatal("complete claim with untested rows accepted")
	}
	// Hand-built Report bypassing Build: section omitted, no claim.
	rep := Report{Coverage: bad}
	if out := Markdown(rep); !strings.Contains(out, "No coverage claim is made") {
		t.Fatalf("hand-built invalid coverage rendered:\n%s", out)
	}
}

func TestCoverageAbsentRendersNoSection(t *testing.T) {
	rep, err := Build(Input{
		Matrix: []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(Markdown(rep), "Permutation coverage") {
		t.Fatal("coverage section rendered without input")
	}
}
