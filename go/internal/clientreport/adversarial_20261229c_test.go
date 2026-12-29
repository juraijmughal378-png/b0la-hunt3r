package clientreport

import (
	"strings"
	"testing"
)

// Third pass 2026-12-29c: duplicate checks compared raw
// lines, but rendering scrubs credential values, so two
// lines differing only in the secret value printed as the
// identical row twice.
func TestDuplicateAfterScrubLinesRefused20261229c(t *testing.T) {
	secret := strings.Repeat("aB3x", 8)
	other := strings.Repeat("cD4y", 8)
	tel := &TelemetrySummary{Total: 3, Violations: 2, ReadViolations: 2,
		ExpectedOwn: 1, DistinctReaders: 1, DistinctOwners: 1,
		ViolationLines: []string{"row password=" + secret, "row password=" + other}}
	if out := Markdown(Report{Telemetry: tel}); !strings.Contains(out, "Telemetry summary omitted") {
		t.Errorf("telemetry duplicate-after-scrub lines rendered:\n%s", out)
	}
	diff := coverageDiffFixture()
	diff.ChangeLines = []string{"row password=" + secret, "row password=" + other}
	if out := Markdown(Report{CoverageDiff: diff}); !strings.Contains(out, "Coverage diff summary omitted") {
		t.Errorf("diff duplicate-after-scrub lines rendered:\n%s", out)
	}
	// Controls: genuinely distinct lines still render.
	tel.ViolationLines = []string{"row one", "row two"}
	if out := Markdown(Report{Telemetry: tel}); !strings.Contains(out, "row two") {
		t.Errorf("valid telemetry no longer renders:\n%s", out)
	}
	if out := Markdown(Report{CoverageDiff: coverageDiffFixture()}); !strings.Contains(out, "Regressions: 1") {
		t.Errorf("valid diff no longer renders:\n%s", out)
	}
}
