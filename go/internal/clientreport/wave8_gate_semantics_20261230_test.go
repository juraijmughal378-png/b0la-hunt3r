package clientreport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
)

// Lane BG wave8 2026-12-30: coverage/trend/diff gate
// semantics, second pass like lane C did for fp-triage.
// A tripped gate reason is a client claim: producer-form
// reasons must agree with the counts beside them, a
// reason for a gate never evaluated (or an invented
// reason) must not render, and a deterministic evaluated
// gate whose trigger holds must not omit its reason
// beside another gate's trip. Coverage's Complete line
// must not claim rows remain beside an empty plan.
func TestWave8GateSemantics20261230(t *testing.T) {
	matrix := []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}}

	diffBad := map[string]func(*CoverageDiffSummary){
		"invented reason": func(c *CoverageDiffSummary) {
			c.GateReasons = []string{"fail-on-regression: all fixed, ship it"}
		},
		"regression count mismatch": func(c *CoverageDiffSummary) {
			c.GateReasons = []string{"fail-on-regression: 99 regression row(s); 1 new confirmed row(s)"}
		},
		"omitted derivable subreason": func(c *CoverageDiffSummary) {
			c.GateReasons = []string{"fail-on-regression: 1 regression row(s)"}
		},
		"reason for unevaluated gate": func(c *CoverageDiffSummary) {
			c.GateReasons = []string{"fail-on-new-confirmed: 1 new confirmed row(s)"}
		},
		"new confirmed count mismatch": func(c *CoverageDiffSummary) {
			c.GateEvaluated = []string{"fail-on-regression", "fail-on-new-confirmed"}
			c.GateReasons = []string{
				"fail-on-regression: 1 new confirmed row(s); 1 regression row(s)",
				"fail-on-new-confirmed: 9 new confirmed row(s)",
			}
		},
		"disguised count mismatch": func(c *CoverageDiffSummary) {
			c.GateEvaluated = []string{"fail-on-new-confirmed"}
			c.GateReasons = []string{"  FAIL-ON-NEW-CONFIRMED:\n 9 new confirmed row(s) "}
		},
		"min coverage cited mismatch": func(c *CoverageDiffSummary) {
			c.GateEvaluated = []string{"min-coverage"}
			c.GateReasons = []string{"min-coverage: current coverage 99.9% is below the 100.0% floor"}
		},
		"max change above count bound": func(c *CoverageDiffSummary) {
			c.GateEvaluated = []string{"max-change-percent"}
			c.GateReasons = []string{"max-change-percent: 99.9% of planned rows changed, above the 1.0% volatility ceiling"}
		},
		"new untested above current untested": func(c *CoverageDiffSummary) {
			c.GateEvaluated = []string{"fail-on-new-untested"}
			c.GateReasons = []string{"fail-on-new-untested: 99 row(s) newly untested (added or coverage lost)"}
		},
		"gate pass beside untested growth": func(c *CoverageDiffSummary) {
			*c = CoverageDiffSummary{
				BaselinePlanned: 10, CurrentPlanned: 20,
				BaselineExecuted: 5, CurrentExecuted: 10,
				BaselineCoverage: 50, CurrentCoverage: 50,
				Added:         10,
				GateEvaluated: []string{"fail-on-regression"},
			}
		},
	}
	for name, mutate := range diffBad {
		c := coverageDiffFixture()
		mutate(c)
		if _, err := Build(Input{Matrix: matrix, CoverageDiff: c}); err == nil {
			t.Errorf("diff %s: Build accepted contradictory gate", name)
		}
		if out := Markdown(Report{CoverageDiff: c}); !strings.Contains(out, "Coverage diff summary omitted") {
			t.Errorf("diff %s: rendered MD instead of omitting:\n%s", name, out)
		}
		if out := HTML(Report{CoverageDiff: c}); !strings.Contains(out, "Coverage diff summary omitted") {
			t.Errorf("diff %s: rendered HTML instead of omitting:\n%s", name, out)
		}
	}

	trendBad := map[string]func(*CoverageTrendSummary){
		"invented reason": func(c *CoverageTrendSummary) {
			c.GateReasons = []string{"all fixed, ship it"}
		},
		"flap count mismatch": func(c *CoverageTrendSummary) {
			c.GateReasons = []string{"99 flapping row(s) recorded"}
		},
		"regression count mismatch": func(c *CoverageTrendSummary) {
			c.GateEvaluated = []string{"fail-on-any-regression"}
			c.GateReasons = []string{"99 regression(s) across steps, never netted"}
		},
		"coverage drop largest above range": func(c *CoverageTrendSummary) {
			c.GateEvaluated = []string{"fail-on-coverage-drop"}
			c.GateReasons = []string{"coverage dropped in 1 step(s), largest 99.00 points"}
		},
		"final confirmed mismatch": func(c *CoverageTrendSummary) {
			c.GateEvaluated = []string{"fail-on-final-confirmed"}
			c.GateReasons = []string{"9 confirmed row(s) in final snapshot"}
		},
		"min final cited mismatch": func(c *CoverageTrendSummary) {
			c.GateEvaluated = []string{"min-final-coverage"}
			c.GateReasons = []string{"final coverage 99.99% below 100.00%"}
		},
		"omitted required reason": func(c *CoverageTrendSummary) {
			c.GateEvaluated = []string{"fail-on-flap", "fail-on-any-regression"}
		},
		"reason for unevaluated gate": func(c *CoverageTrendSummary) {
			c.GateReasons = []string{"4 regression(s) across steps, never netted"}
		},
	}
	for name, mutate := range trendBad {
		c := trendFixture()
		mutate(c)
		if _, err := Build(Input{Matrix: matrix, CoverageTrend: c}); err == nil {
			t.Errorf("trend %s: Build accepted contradictory gate", name)
		}
		if out := Markdown(Report{CoverageTrend: c}); !strings.Contains(out, "Coverage trend summary omitted") {
			t.Errorf("trend %s: rendered MD instead of omitting:\n%s", name, out)
		}
		if out := HTML(Report{CoverageTrend: c}); !strings.Contains(out, "Coverage trend summary omitted") {
			t.Errorf("trend %s: rendered HTML instead of omitting:\n%s", name, out)
		}
	}

	// Coverage: an empty plan is not complete, but no
	// untested/conflicting/unknown rows remain either.
	empty := &CoverageSummary{}
	for _, out := range []string{Markdown(Report{Coverage: empty}), HTML(Report{Coverage: empty})} {
		if strings.Contains(out, "rows remain") {
			t.Errorf("empty coverage claims rows remain:\n%s", out)
		}
		if !strings.Contains(out, "no planned rows") {
			t.Errorf("empty coverage does not say why incomplete:\n%s", out)
		}
	}

	// Positive controls: producer-form reasons for every
	// gate, agreeing with the counts, still render. The
	// diff regression reason also carries a subreason the
	// summary cannot derive (unknown executions), which
	// stays allowed in its known form.
	diff := coverageDiffFixture()
	diff.GateEvaluated = []string{"fail-on-regression", "fail-on-new-untested",
		"fail-on-new-confirmed", "max-change-percent", "min-coverage"}
	diff.GateReasons = []string{
		"fail-on-regression: 1 new confirmed row(s); 1 regression row(s); unknown executions grew by 2",
		"fail-on-new-untested: 1 row(s) newly untested (added or coverage lost)",
		"fail-on-new-confirmed: 1 new confirmed row(s)",
		"max-change-percent: 11.1% of planned rows changed, above the 10.0% volatility ceiling",
		"min-coverage: current coverage 16.7% is below the 50.0% floor",
	}
	if _, err := Build(Input{Matrix: matrix, CoverageDiff: diff}); err != nil {
		t.Errorf("consistent diff gate refused: %v", err)
	}
	if out := Markdown(Report{CoverageDiff: diff}); !strings.Contains(out, "tripped") || strings.Contains(out, "summary omitted") {
		t.Errorf("consistent diff gate did not render:\n%s", out)
	}

	trend := trendFixture()
	trend.GateEvaluated = []string{"fail-on-flap", "fail-on-any-regression",
		"fail-on-coverage-drop", "fail-on-final-confirmed", "min-final-coverage"}
	trend.GateReasons = []string{
		"1 flapping row(s) recorded",
		"4 regression(s) across steps, never netted",
		"coverage dropped in 1 step(s), largest 5.56 points",
		"1 confirmed row(s) in final snapshot",
		"final coverage 11.11% below 50.00%",
	}
	if _, err := Build(Input{Matrix: matrix, CoverageTrend: trend}); err != nil {
		t.Errorf("consistent trend gate refused: %v", err)
	}
	if out := Markdown(Report{CoverageTrend: trend}); !strings.Contains(out, "tripped") || strings.Contains(out, "summary omitted") {
		t.Errorf("consistent trend gate did not render:\n%s", out)
	}
	if out := Markdown(Report{Coverage: coverageFixture()}); !strings.Contains(out, "Untested rows: 32") {
		t.Errorf("valid coverage no longer renders:\n%s", out)
	}
}
