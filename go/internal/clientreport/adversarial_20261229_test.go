package clientreport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
)

// Lane D 2026-12-29: duplicate accounting lines must not
// render twice. CoverageDiff validate never checked gate
// reasons for duplicates or count vs evaluated gates, and
// every section compared lines raw while rendering trims
// padding, so " line" + "line" listed one row twice in a
// hand-built report.
func TestAdversarial20261229DuplicateLinesRefused(t *testing.T) {
	matrix := []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}}

	dupReasons := coverageDiffFixture()
	dupReasons.GateReasons = []string{"fail-on-regression: 1 regression row(s)", "fail-on-regression: 1 regression row(s)"}
	if _, err := Build(Input{Matrix: matrix, CoverageDiff: dupReasons}); err == nil {
		t.Error("Build accepted duplicate gate reasons beside one evaluated gate")
	}
	if out := Markdown(Report{CoverageDiff: dupReasons}); !strings.Contains(out, "Coverage diff summary omitted") {
		t.Errorf("hand-built duplicate gate reasons rendered:\n%s", out)
	}

	paddedDiff := coverageDiffFixture()
	paddedDiff.ChangeLines = []string{paddedDiff.ChangeLines[0], "  " + paddedDiff.ChangeLines[0] + " "}
	if out := Markdown(Report{CoverageDiff: paddedDiff}); !strings.Contains(out, "Coverage diff summary omitted") {
		t.Errorf("padding-duplicate change lines rendered:\n%s", out)
	}
	if out := HTML(Report{CoverageDiff: paddedDiff}); !strings.Contains(out, "Coverage diff summary omitted") {
		t.Errorf("padding-duplicate change lines rendered in HTML:\n%s", out)
	}

	paddedTrend := trendFixture()
	paddedTrend.FlappingRows, paddedTrend.ConfirmedFlaps = 2, 2
	paddedTrend.FlapLines = []string{paddedTrend.FlapLines[0], " " + paddedTrend.FlapLines[0]}
	if out := Markdown(Report{CoverageTrend: paddedTrend}); !strings.Contains(out, "Coverage trend summary omitted") {
		t.Errorf("padding-duplicate flap lines rendered:\n%s", out)
	}

	cov := &CoverageSummary{
		Planned: 2, ExecutedRows: 0, Untested: 2,
		UntestedRows: []string{"GET /api/notes/{id} owner=alice as=bob", " GET /api/notes/{id} owner=alice as=bob "},
	}
	if out := Markdown(Report{Coverage: cov}); !strings.Contains(out, "Coverage summary omitted") {
		t.Errorf("padding-duplicate untested rows rendered:\n%s", out)
	}

	// Positive controls: the honest fixtures still render.
	if out := Markdown(Report{CoverageDiff: coverageDiffFixture()}); !strings.Contains(out, "Regressions: 1") {
		t.Errorf("valid diff no longer renders:\n%s", out)
	}
	if out := Markdown(Report{CoverageTrend: trendFixture()}); !strings.Contains(out, "Flapping rows: 1") {
		t.Errorf("valid trend no longer renders:\n%s", out)
	}
	cov.UntestedRows = cov.UntestedRows[:1]
	if out := Markdown(Report{Coverage: cov}); !strings.Contains(out, "Untested rows: 2") {
		t.Errorf("valid coverage no longer renders:\n%s", out)
	}
}
