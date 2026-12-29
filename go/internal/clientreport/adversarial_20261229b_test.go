package clientreport

import (
	"math"
	"strings"
	"testing"
)

// Lane Y second pass (2026-12-29): hand-built summaries
// whose lines/counts exceed every other bound in the
// section. CoverageDiff ChangeLines had no bound against
// its change counts (every sibling section bounds its
// lines), and Coverage Unknown/Untestable escaped the
// 1e6 bound every other count carries.
func TestHandBuiltSummaryLinesAndCountsBounded20261229b(t *testing.T) {
	diff := coverageDiffFixture()
	diff.ChangeLines = []string{
		"[regression] GET /a owner=b accessed-as=a untested -> confirmed",
		"[regression] GET /b owner=b accessed-as=a untested -> confirmed",
		"[regression] GET /c owner=b accessed-as=a untested -> confirmed",
		"[regression] GET /d owner=b accessed-as=a untested -> confirmed",
		"[regression] GET /e owner=b accessed-as=a untested -> confirmed",
	}
	// Fixture counts: regressions 1 + improvements 3 = 4
	// changes; five change lines cannot be its listing.
	if out := Markdown(Report{CoverageDiff: diff}); !strings.Contains(out, "Coverage diff summary omitted") {
		t.Errorf("change lines exceeding change counts rendered:\n%s", out)
	}
	if out := HTML(Report{CoverageDiff: diff}); !strings.Contains(out, "Coverage diff summary omitted") {
		t.Errorf("change lines exceeding change counts rendered in HTML:\n%s", out)
	}

	maxInt := math.MaxInt
	for name, cov := range map[string]*CoverageSummary{
		"unknown":    {Planned: 1, ExecutedRows: 1, NotConfirmed: 1, CoveragePercent: 100, UnknownExecs: maxInt},
		"untestable": {Planned: 1, ExecutedRows: 1, NotConfirmed: 1, CoveragePercent: 100, UntestableOps: maxInt, Complete: true},
	} {
		if out := Markdown(Report{Coverage: cov}); !strings.Contains(out, "Coverage summary omitted") {
			t.Errorf("%s: unbounded count rendered:\n%s", name, out)
		}
	}

	// Controls: honest fixtures still render.
	if out := Markdown(Report{CoverageDiff: coverageDiffFixture()}); !strings.Contains(out, "Regressions: 1") {
		t.Errorf("valid diff no longer renders:\n%s", out)
	}
	cov := &CoverageSummary{Planned: 1, ExecutedRows: 1, NotConfirmed: 1,
		CoveragePercent: 100, UnknownExecs: 2, UntestableOps: 3}
	if out := Markdown(Report{Coverage: cov}); !strings.Contains(out, "Unknown executions") {
		t.Errorf("valid coverage no longer renders:\n%s", out)
	}
}
