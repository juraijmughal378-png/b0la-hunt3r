package clientreport

import (
	"fmt"
	"strings"
)

// Lane BG wave8 2026-12-30: gate-reason semantics for
// the coverage diff/trend summaries, second pass like
// lane C did for fp-triage. The producers
// (permdiff.evaluateGate, permtrend.evaluate) emit one
// reason per evaluated gate in a fixed form derived
// from the counts; the summary carries those counts, so
// an invented reason, a reason for a gate never
// evaluated, a count the summary denies, or a missing
// reason for a deterministic gate whose trigger holds
// is a contradictory client claim and must not render.
// Forms are checked under case/whitespace folding, as
// in lane C. Threshold gates (min/max coverage) do not
// store their threshold, so their cited figure is
// checked against the counts and the trip inequality
// allowing the producer's rounding, mirroring the
// producer parsers. Diff subreasons the summary cannot
// derive (unknown/untestable growth, complete lost)
// stay allowed in their known producer form.
func normGateReason(reason string) string {
	return strings.ToLower(strings.Join(strings.Fields(scrub(reason)), " "))
}

func (c *CoverageDiffSummary) validateGateReasons() error {
	evaluated := map[string]bool{}
	for _, name := range c.GateEvaluated {
		evaluated[name] = true
	}
	seen := map[string]bool{}
	for _, reason := range c.GateReasons {
		norm := normGateReason(reason)
		var gate string
		switch {
		case strings.HasPrefix(norm, "fail-on-regression: "):
			gate = "fail-on-regression"
			if err := c.validateRegressionReason(norm); err != nil {
				return err
			}
		case strings.HasPrefix(norm, "fail-on-new-untested: "):
			gate = "fail-on-new-untested"
			var n int
			if _, err := fmt.Sscanf(norm, "fail-on-new-untested: %d row(s) newly untested (added or coverage lost)", &n); err != nil ||
				norm != fmt.Sprintf("fail-on-new-untested: %d row(s) newly untested (added or coverage lost)", n) ||
				n < c.AddedUntested || n < 1 || n > c.CurrentPlanned-c.CurrentExecuted {
				return fmt.Errorf("coverage diff summary gate reason contradicts counts")
			}
		case strings.HasPrefix(norm, "fail-on-new-confirmed: "):
			gate = "fail-on-new-confirmed"
			var n int
			if _, err := fmt.Sscanf(norm, "fail-on-new-confirmed: %d new confirmed row(s)", &n); err != nil ||
				norm != fmt.Sprintf("fail-on-new-confirmed: %d new confirmed row(s)", n) ||
				n != c.NewConfirmed || n < 1 {
				return fmt.Errorf("coverage diff summary gate reason contradicts counts")
			}
		case strings.HasPrefix(norm, "max-change-percent: "):
			gate = "max-change-percent"
			var pct, ceiling float64
			changed := c.Regressions + c.Improvements + c.Ambiguous +
				c.Drift + c.Added + c.Removed
			denom := c.BaselinePlanned
			if c.CurrentPlanned > denom {
				denom = c.CurrentPlanned
			}
			var bound float64
			if denom > 0 {
				bound = float64(changed) * 100 / float64(denom)
			}
			if _, err := fmt.Sscanf(norm, "max-change-percent: %f%% of planned rows changed, above the %f%% volatility ceiling", &pct, &ceiling); err != nil ||
				norm != fmt.Sprintf("max-change-percent: %.1f%% of planned rows changed, above the %.1f%% volatility ceiling", pct, ceiling) ||
				ceiling < 0 || ceiling > 100 || pct <= 0 ||
				ceiling >= pct+0.05 || pct-0.05 > bound {
				return fmt.Errorf("coverage diff summary gate reason contradicts counts")
			}
		case strings.HasPrefix(norm, "min-coverage: "):
			gate = "min-coverage"
			var current, floor float64
			if _, err := fmt.Sscanf(norm, "min-coverage: current coverage %f%% is below the %f%% floor", &current, &floor); err != nil ||
				norm != fmt.Sprintf("min-coverage: current coverage %.1f%% is below the %.1f%% floor", current, floor) ||
				fmt.Sprintf("%.1f", current) != fmt.Sprintf("%.1f", c.CurrentCoverage) ||
				floor < 0 || floor > 100 || floor+0.05 <= c.CurrentCoverage {
				return fmt.Errorf("coverage diff summary gate reason contradicts counts")
			}
		default:
			return fmt.Errorf("coverage diff summary gate reason is not a producer reason")
		}
		if !evaluated[gate] || seen[gate] {
			return fmt.Errorf("coverage diff summary gate reason for an unevaluated or repeated gate")
		}
		seen[gate] = true
	}
	if evaluated["fail-on-regression"] && len(c.derivableRegressionReasons()) > 0 && !seen["fail-on-regression"] {
		return fmt.Errorf("coverage diff summary gate omits the regression reason its counts require")
	}
	if evaluated["fail-on-new-untested"] && c.AddedUntested > 0 && !seen["fail-on-new-untested"] {
		return fmt.Errorf("coverage diff summary gate omits the new-untested reason its counts require")
	}
	if evaluated["fail-on-new-confirmed"] && c.NewConfirmed > 0 && !seen["fail-on-new-confirmed"] {
		return fmt.Errorf("coverage diff summary gate omits the new-confirmed reason its counts require")
	}
	return nil
}

// derivableRegressionReasons are the fail-on-regression
// subreasons the summary counts fully determine.
func (c *CoverageDiffSummary) derivableRegressionReasons() []string {
	var out []string
	if c.Regressions > 0 {
		out = append(out, fmt.Sprintf("%d regression row(s)", c.Regressions))
	}
	if c.NewConfirmed > 0 {
		out = append(out, fmt.Sprintf("%d new confirmed row(s)", c.NewConfirmed))
	}
	if c.CurrentCoverage < c.BaselineCoverage-1e-9 {
		out = append(out, "coverage percent dropped")
	}
	if delta := (c.CurrentPlanned - c.CurrentExecuted) -
		(c.BaselinePlanned - c.BaselineExecuted); delta > 0 {
		out = append(out, fmt.Sprintf("untested rows grew by %d", delta))
	}
	if c.Removed > 0 {
		out = append(out, fmt.Sprintf("%d row(s) left the plan — denominator shrink is not a pass", c.Removed))
	}
	if c.Drift > 0 {
		out = append(out, fmt.Sprintf("%d row(s) drifted in plan meaning — incomparable rows cannot pass a regression gate", c.Drift))
	}
	if c.CurrentPlanned == 0 {
		out = append(out, "current plan is empty — an empty denominator is not a pass")
	}
	return out
}

func (c *CoverageDiffSummary) validateRegressionReason(norm string) error {
	want := map[string]bool{}
	for _, sub := range c.derivableRegressionReasons() {
		want[sub] = true
	}
	present := map[string]bool{}
	for _, sub := range strings.Split(strings.TrimPrefix(norm, "fail-on-regression: "), "; ") {
		if present[sub] {
			return fmt.Errorf("coverage diff summary gate reason repeats a subreason")
		}
		present[sub] = true
		if want[sub] {
			continue
		}
		if isDerivableRegressionForm(sub) || !isKnownRegressionExtra(sub) {
			return fmt.Errorf("coverage diff summary gate reason contradicts counts")
		}
	}
	for sub := range want {
		if !present[sub] {
			return fmt.Errorf("coverage diff summary gate reason omits a subreason its counts require")
		}
	}
	return nil
}

// isDerivableRegressionForm reports whether sub has a
// derivable subreason's shape (so a non-matching one
// cites a count or condition the summary denies).
func isDerivableRegressionForm(sub string) bool {
	var n int
	for _, form := range []string{
		"%d regression row(s)", "%d new confirmed row(s)",
		"untested rows grew by %d",
		"%d row(s) left the plan — denominator shrink is not a pass",
		"%d row(s) drifted in plan meaning — incomparable rows cannot pass a regression gate",
	} {
		if _, err := fmt.Sscanf(sub, form, &n); err == nil &&
			sub == fmt.Sprintf(form, n) {
			return true
		}
	}
	return sub == "coverage percent dropped" ||
		sub == "current plan is empty — an empty denominator is not a pass"
}

// isKnownRegressionExtra reports whether sub is a
// producer subreason the summary cannot derive, in its
// exact form with a positive count.
func isKnownRegressionExtra(sub string) bool {
	switch sub {
	case "listed untestable operations grew", "complete coverage was lost":
		return true
	}
	var n int
	for _, form := range []string{
		"unknown executions grew by %d",
		"untestable operations grew by %d",
		"%d operation(s) entered the untestable set",
	} {
		if _, err := fmt.Sscanf(sub, form, &n); err == nil &&
			sub == fmt.Sprintf(form, n) && n > 0 {
			return true
		}
	}
	var label string
	if _, err := fmt.Sscanf(sub, "unknown executions of reason %s grew by %d", &label, &n); err == nil &&
		sub == fmt.Sprintf("unknown executions of reason %s grew by %d", label, n) && n > 0 {
		switch label {
		case "unrecognised_verdict", "row_id_not_in_plan", "row_id_tuple_mismatch",
			"class_mismatch", "tuple_ambiguous_template", "tuple_not_in_plan":
			return true
		}
	}
	return false
}

func (c *CoverageTrendSummary) validateGateReasons() error {
	evaluated := map[string]bool{}
	for _, name := range c.GateEvaluated {
		evaluated[name] = true
	}
	seen := map[string]bool{}
	for _, reason := range c.GateReasons {
		norm := normGateReason(reason)
		var gate string
		var n int
		switch {
		case strings.HasSuffix(norm, " flapping row(s) recorded"):
			gate = "fail-on-flap"
			if _, err := fmt.Sscanf(norm, "%d flapping row(s) recorded", &n); err != nil ||
				norm != fmt.Sprintf("%d flapping row(s) recorded", n) ||
				n != c.FlappingRows || n < 1 {
				return fmt.Errorf("coverage trend summary gate reason contradicts counts")
			}
		case strings.HasSuffix(norm, " regression(s) across steps, never netted"):
			gate = "fail-on-any-regression"
			if _, err := fmt.Sscanf(norm, "%d regression(s) across steps, never netted", &n); err != nil ||
				norm != fmt.Sprintf("%d regression(s) across steps, never netted", n) ||
				n != c.Regressions || n < 1 {
				return fmt.Errorf("coverage trend summary gate reason contradicts counts")
			}
		case strings.HasPrefix(norm, "coverage dropped in "):
			gate = "fail-on-coverage-drop"
			var largest float64
			if _, err := fmt.Sscanf(norm, "coverage dropped in %d step(s), largest %f points", &n, &largest); err != nil ||
				norm != fmt.Sprintf("coverage dropped in %d step(s), largest %.2f points", n, largest) ||
				n != c.CoverageDrops || n < 1 || largest < 0 ||
				largest > c.MaxCoverage-c.MinCoverage+0.005+1e-9 {
				return fmt.Errorf("coverage trend summary gate reason contradicts counts")
			}
		case strings.HasSuffix(norm, " confirmed row(s) in final snapshot"):
			gate = "fail-on-final-confirmed"
			if _, err := fmt.Sscanf(norm, "%d confirmed row(s) in final snapshot", &n); err != nil ||
				norm != fmt.Sprintf("%d confirmed row(s) in final snapshot", n) ||
				n != c.FinalConfirmed || n < 1 {
				return fmt.Errorf("coverage trend summary gate reason contradicts counts")
			}
		case strings.HasPrefix(norm, "final coverage "):
			gate = "min-final-coverage"
			var final, floor float64
			if _, err := fmt.Sscanf(norm, "final coverage %f%% below %f%%", &final, &floor); err != nil ||
				norm != fmt.Sprintf("final coverage %.2f%% below %.2f%%", final, floor) ||
				fmt.Sprintf("%.2f", final) != fmt.Sprintf("%.2f", c.FinalCoverage) ||
				floor < 0 || floor > 100 || floor+0.005 <= c.FinalCoverage {
				return fmt.Errorf("coverage trend summary gate reason contradicts counts")
			}
		default:
			return fmt.Errorf("coverage trend summary gate reason is not a producer reason")
		}
		if !evaluated[gate] || seen[gate] {
			return fmt.Errorf("coverage trend summary gate reason for an unevaluated or repeated gate")
		}
		seen[gate] = true
	}
	for gate, count := range map[string]int{
		"fail-on-flap": c.FlappingRows, "fail-on-any-regression": c.Regressions,
		"fail-on-coverage-drop": c.CoverageDrops, "fail-on-final-confirmed": c.FinalConfirmed,
	} {
		if evaluated[gate] && count > 0 && !seen[gate] {
			return fmt.Errorf("coverage trend summary gate omits a reason its counts require")
		}
	}
	return nil
}
