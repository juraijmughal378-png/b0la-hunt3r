package permtrend

import (
	"fmt"
	"strings"
)

func RenderText(t Trend) string {
	var b strings.Builder
	b.WriteString("B0LA-HUNT3R permutation coverage trend\n")
	b.WriteString(t.Notice + "\n\n")
	fmt.Fprintf(&b, "snapshots: %d  final coverage: %.2f%%  min: %.2f%%  max: %.2f%%  drops: %d  sawtooth: %v\n",
		len(t.Snapshots), t.FinalCoverage, t.MinCoverage, t.MaxCoverage, t.CoverageDrops, t.Sawtooth)
	fmt.Fprintf(&b, "regressions (never netted): %d  improvements: %d  new confirmed: %d\n",
		t.TotalRegressions, t.TotalImprovements, t.TotalNewConfirmed)
	fmt.Fprintf(&b, "flapping rows: %d (confirmed %d, coverage %d)  unstable (3+ transitions): %d\n",
		t.FlappingRows, t.ConfirmedFlaps, t.CoverageFlaps, t.UnstableRows)
	fmt.Fprintf(&b, "ever confirmed: %d  final confirmed: %d  state-changing ever/final confirmed: %d/%d\n\n",
		t.EverConfirmedRows, t.FinalConfirmedRows, t.StateChangingEverConfirmed, t.StateChangingFinalConfirmed)
	b.WriteString("SNAPSHOTS\n")
	for _, s := range t.Snapshots {
		fmt.Fprintf(&b, "  [%d] planned %d executed %d untested %d coverage %.2f%% confirmed %d unknown %d untestable %d complete %v\n",
			s.Index, s.Planned, s.Executed, s.Untested, s.Coverage, s.Confirmed, s.Unknown, s.Untestable, s.Complete)
	}
	b.WriteString("\nSTEPS\n")
	for _, s := range t.Steps {
		fmt.Fprintf(&b, "  %d->%d coverage %+.2f points regressions %d improvements %d ambiguous %d drift %d added %d removed %d new-confirmed %d\n",
			s.From, s.To, s.CoverageDelta, s.Regressions, s.Improvements, s.Ambiguous, s.Drift, s.Added, s.Removed, s.NewConfirmed)
	}
	flaps := 0
	for _, h := range t.Histories {
		if h.ConfirmedFlap || h.CoverageFlap {
			flaps++
		}
	}
	fmt.Fprintf(&b, "\nFLAPPING ROWS (%d)\n", flaps)
	for _, h := range t.Histories {
		if !h.ConfirmedFlap && !h.CoverageFlap {
			continue
		}
		kind := "coverage"
		if h.ConfirmedFlap {
			kind = "confirmed"
		}
		fmt.Fprintf(&b, "  [%s] %s %s owner=%s as=%s class=%s states=%s\n",
			kind, h.Method, h.Path, h.Owner, h.AccessedAs, h.Class, strings.Join(h.States, " -> "))
	}
	if len(t.Gate.Evaluated) == 0 {
		b.WriteString("\ngate: not evaluated (informational)\n")
	} else if t.Gate.Tripped {
		fmt.Fprintf(&b, "\ngate: TRIPPED (%s)\n", strings.Join(t.Gate.Reasons, "; "))
	} else {
		fmt.Fprintf(&b, "\ngate: PASS (%s)\n", strings.Join(t.Gate.Evaluated, ", "))
	}
	return b.String()
}
