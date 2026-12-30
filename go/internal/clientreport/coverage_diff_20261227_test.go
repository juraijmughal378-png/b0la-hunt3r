package clientreport

import (
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"testing"
)

func coverageDiffFixture() *CoverageDiffSummary {
	return &CoverageDiffSummary{
		BaselinePlanned: 36, CurrentPlanned: 36,
		BaselineExecuted: 4, CurrentExecuted: 6,
		BaselineCoverage: 11.11111111111111, CurrentCoverage: 16.666666666666668,
		Regressions: 1, Improvements: 3, NewConfirmed: 1,
		GateEvaluated: []string{"fail-on-regression"},
		GateTripped:   true,
		GateReasons:   []string{"fail-on-regression: 1 new confirmed row(s); 1 regression row(s)"},
		ChangeLines: []string{
			"[regression] GET /api/notes/{noteId} owner=bob accessed-as=alice untested -> confirmed",
		},
	}
}

func TestCoverageDiffSectionRendersBothFormats(t *testing.T) {
	rep, err := Build(Input{
		Matrix:       []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}},
		CoverageDiff: coverageDiffFixture(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{
		"md": Markdown(rep), "html": HTML(rep),
	} {
		for _, want := range []string{
			"Coverage change since baseline (perm-diff)",
			"Regressions: 1 (new confirmed: 1)",
			"authenticity is not verified",
			"No regression is not a clean bill of health",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
	}
}

func TestCoverageDiffInvalidRefusedAndOmitted(t *testing.T) {
	bad := coverageDiffFixture()
	bad.CurrentExecuted = 99
	if _, err := Build(Input{Matrix: []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}}, CoverageDiff: bad}); err == nil {
		t.Fatal("invalid coverage diff accepted by Build")
	}
	rep := Report{CoverageDiff: bad}
	if out := Markdown(rep); !strings.Contains(out, "Coverage diff summary omitted") {
		t.Fatalf("hand-built invalid diff rendered:\n%s", out)
	}
	if out := HTML(rep); !strings.Contains(out, "Coverage diff summary omitted") {
		t.Fatalf("hand-built invalid diff rendered in HTML:\n%s", out)
	}
}

func TestCoverageDiffAbsentRendersNoSection(t *testing.T) {
	rep, err := Build(Input{Matrix: []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(Markdown(rep), "Coverage change since baseline") {
		t.Fatal("section rendered without input")
	}
}
