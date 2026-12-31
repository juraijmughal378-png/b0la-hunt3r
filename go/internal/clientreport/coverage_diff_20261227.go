package clientreport

import (
	"fmt"
	"html"
	"math"
	"strings"
	"unicode/utf8"
)

// CoverageDiffSummary is the perm-diff accounting
// (CLI 201) carried into a client report: how the
// recorded tested surface changed between a baseline
// coverage snapshot and the current one. Plain fields
// only — the caller converts from permdiff.Diff after
// permdiff.ParseDiff validation, so this package does
// not import the planner stack.
//
// Honesty: both snapshots are operator-supplied and
// their authenticity is not verified by the diff or by
// this report; a removed row is not evidence of a fix,
// and no regression is not a clean bill of health. Both
// statements render on the section.
type CoverageDiffSummary struct {
	BaselinePlanned  int
	CurrentPlanned   int
	BaselineExecuted int
	CurrentExecuted  int
	BaselineCoverage float64
	CurrentCoverage  float64
	Regressions      int
	Improvements     int
	Ambiguous        int
	Drift            int
	Added            int
	AddedUntested    int
	Removed          int
	NewConfirmed     int
	GateEvaluated    []string
	GateTripped      bool
	GateReasons      []string
	// ChangeLines lists row changes in priority order,
	// pre-rendered one per line by the caller. Scrubbed
	// at Build like every other stored field.
	ChangeLines []string
}

func (c *CoverageDiffSummary) validate() error {
	if c == nil {
		return nil
	}
	for name, v := range map[string]int{
		"baseline_planned": c.BaselinePlanned, "current_planned": c.CurrentPlanned,
		"baseline_executed": c.BaselineExecuted, "current_executed": c.CurrentExecuted,
		"regressions": c.Regressions, "improvements": c.Improvements,
		"ambiguous": c.Ambiguous, "drift": c.Drift, "added": c.Added,
		"added_untested": c.AddedUntested, "removed": c.Removed,
		"new_confirmed": c.NewConfirmed,
	} {
		if v < 0 {
			return fmt.Errorf("coverage diff summary %s is negative", name)
		}
	}
	if c.BaselineExecuted > c.BaselinePlanned || c.CurrentExecuted > c.CurrentPlanned {
		return fmt.Errorf("coverage diff summary executed rows exceed planned rows")
	}
	for name, v := range map[string]int{
		"added": c.Added, "removed": c.Removed,
		"regressions": c.Regressions, "improvements": c.Improvements,
		"ambiguous": c.Ambiguous, "drift": c.Drift,
		"new_confirmed": c.NewConfirmed, "added_untested": c.AddedUntested,
		"baseline_planned": c.BaselinePlanned, "current_planned": c.CurrentPlanned,
	} {
		if v > 1000000 {
			return fmt.Errorf("coverage diff summary %s exceeds the accepted bound", name)
		}
	}
	seenGate := map[string]bool{}
	for _, name := range c.GateEvaluated {
		if seenGate[name] {
			return fmt.Errorf("coverage diff summary repeats a gate name")
		}
		seenGate[name] = true
	}
	if c.CurrentPlanned-c.BaselinePlanned != c.Added-c.Removed {
		return fmt.Errorf("coverage diff summary planned change disagrees with added-removed")
	}
	for _, pct := range []struct {
		planned, executed int
		value             float64
	}{
		{c.BaselinePlanned, c.BaselineExecuted, c.BaselineCoverage},
		{c.CurrentPlanned, c.CurrentExecuted, c.CurrentCoverage},
	} {
		var want float64
		if pct.planned > 0 {
			want = float64(pct.executed) * 100 / float64(pct.planned)
		}
		if math.Abs(pct.value-want) > 1e-9 {
			return fmt.Errorf("coverage diff summary percent disagrees with its counts")
		}
	}
	for _, name := range c.GateEvaluated {
		switch name {
		case "fail-on-regression", "fail-on-new-untested",
			"fail-on-new-confirmed", "min-coverage", "max-change-percent":
		default:
			return fmt.Errorf("coverage diff summary carries an unknown gate name")
		}
		if !c.GateTripped {
			if name == "fail-on-regression" && (c.Regressions > 0 || c.NewConfirmed > 0 ||
				c.Removed > 0 || c.Drift > 0 || c.CurrentPlanned == 0 ||
				c.CurrentCoverage < c.BaselineCoverage-1e-9 ||
				(c.CurrentPlanned-c.CurrentExecuted)-
					(c.BaselinePlanned-c.BaselineExecuted) > 0) ||
				name == "fail-on-new-confirmed" && c.NewConfirmed > 0 ||
				name == "fail-on-new-untested" && c.AddedUntested > 0 {
				return fmt.Errorf("coverage diff summary gate claims pass beside counts that trip it")
			}
		}
	}
	if c.GateTripped && len(c.GateEvaluated) == 0 {
		return fmt.Errorf("coverage diff summary gate tripped without an evaluated gate")
	}
	for _, line := range append(append([]string{}, c.GateReasons...), c.ChangeLines...) {
		if strings.TrimSpace(line) == "" {
			return fmt.Errorf("coverage diff summary carries an empty line")
		}
		if len(line) > 16384 || !utf8.ValidString(line) {
			return fmt.Errorf("coverage diff summary line exceeds the line bound")
		}
	}
	if c.AddedUntested > c.Added {
		return fmt.Errorf("coverage diff summary added-untested exceeds added")
	}
	for _, pct := range []float64{c.BaselineCoverage, c.CurrentCoverage} {
		if math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 || pct > 100 {
			return fmt.Errorf("coverage diff summary percent outside 0-100")
		}
	}
	if c.GateTripped && len(c.GateReasons) == 0 {
		return fmt.Errorf("coverage diff summary gate tripped without reasons")
	}
	if !c.GateTripped && len(c.GateReasons) > 0 {
		return fmt.Errorf("coverage diff summary gate carries reasons but did not trip")
	}
	// Gate reasons are one per evaluated gate (the trend
	// section already enforces this): duplicates or more
	// reasons than gates inflate the gate accounting
	// (lane D 2026-12-29). Lines compare trimmed, as
	// rendering trims padding.
	if len(c.GateReasons) > len(c.GateEvaluated) {
		return fmt.Errorf("coverage diff summary gate reasons exceed evaluated gates")
	}
	seenReason := map[string]bool{}
	for _, line := range c.GateReasons {
		key := dupLineKey(line)
		if seenReason[key] {
			return fmt.Errorf("coverage diff summary lists a gate reason twice")
		}
		seenReason[key] = true
	}
	// Change lines list row changes, so they cannot
	// outnumber the changes the counts record (lane Y
	// 2026-12-29b; every sibling section bounds its
	// lines this way). NewConfirmed/AddedUntested are
	// subsets of regressions/added, not extra changes.
	if len(c.ChangeLines) > c.Regressions+c.Improvements+
		c.Ambiguous+c.Drift+c.Added+c.Removed {
		return fmt.Errorf("coverage diff summary lists more change lines than changes")
	}
	seen := map[string]bool{}
	for _, line := range c.ChangeLines {
		key := dupLineKey(line)
		if seen[key] {
			return fmt.Errorf("coverage diff summary lists a change twice")
		}
		seen[key] = true
	}
	return c.validateGateReasons()
}

func copyCoverageDiff(in *CoverageDiffSummary) *CoverageDiffSummary {
	if in == nil {
		return nil
	}
	out := *in
	out.GateEvaluated = make([]string, len(in.GateEvaluated))
	for i, name := range in.GateEvaluated {
		out.GateEvaluated[i] = scrub(strings.TrimSpace(name))
	}
	out.GateReasons = make([]string, len(in.GateReasons))
	for i, r := range in.GateReasons {
		out.GateReasons[i] = scrub(strings.TrimSpace(r))
	}
	out.ChangeLines = make([]string, len(in.ChangeLines))
	for i, line := range in.ChangeLines {
		out.ChangeLines[i] = scrub(strings.TrimSpace(line))
	}
	return &out
}

const coverageDiffHonesty = "Both coverage snapshots behind this diff are " +
	"operator-supplied and their authenticity is not verified by this report; " +
	"evidence packs carry the proof. Plan coverage is not app coverage. " +
	"A row leaving the plan is not evidence it was removed or fixed, and a " +
	"confirmed row becoming not_confirmed is a recorded-verdict change, not " +
	"proof of remediation. No regression is not a clean bill of health."

func (c *CoverageDiffSummary) gateLine() string {
	if len(c.GateEvaluated) == 0 {
		return "Gate: not evaluated (informational diff)."
	}
	if c.GateTripped {
		return "Gate: **tripped** — " + strings.Join(c.GateReasons, "; ") + "."
	}
	return "Gate: pass (" + strings.Join(c.GateEvaluated, ", ") + ")."
}

func renderCoverageDiffMD(c *CoverageDiffSummary) string {
	var b strings.Builder
	b.WriteString("## Coverage change since baseline (perm-diff)\n\n")
	if err := c.validate(); err != nil {
		b.WriteString("Coverage diff summary omitted: it failed validation and was " +
			"not rendered. No coverage-change claim is made.\n\n")
		return b.String()
	}
	fmt.Fprintf(&b, "- Planned rows: %d -> %d; executed rows: %d -> %d; coverage: %.1f%% -> %.1f%%\n",
		c.BaselinePlanned, c.CurrentPlanned, c.BaselineExecuted, c.CurrentExecuted,
		c.BaselineCoverage, c.CurrentCoverage)
	fmt.Fprintf(&b, "- Regressions: %d (new confirmed: %d); improvements: %d; ambiguous: %d; plan drift: %d\n",
		c.Regressions, c.NewConfirmed, c.Improvements, c.Ambiguous, c.Drift)
	fmt.Fprintf(&b, "- Added rows: %d (untested: %d); removed rows: %d\n",
		c.Added, c.AddedUntested, c.Removed)
	fmt.Fprintf(&b, "- %s\n", inline(c.gateLine()))
	if len(c.ChangeLines) > 0 {
		if total := c.Regressions + c.Improvements + c.Ambiguous +
			c.Drift + c.Added + c.Removed; len(c.ChangeLines) < total {
			fmt.Fprintf(&b, "\nRow changes (priority order, showing %d of %d):\n\n",
				len(c.ChangeLines), total)
		} else {
			b.WriteString("\nRow changes (priority order):\n\n")
		}
		for _, line := range c.ChangeLines {
			fmt.Fprintf(&b, "- %s\n", inline(line))
		}
	}
	b.WriteString("\n" + coverageDiffHonesty + "\n\n")
	return b.String()
}

func renderCoverageDiffHTML(c *CoverageDiffSummary) string {
	var b strings.Builder
	b.WriteString("<h2 id=\"coverage-diff-heading\">Coverage change since baseline (perm-diff)</h2>\n")
	if err := c.validate(); err != nil {
		b.WriteString("<p>Coverage diff summary omitted: it failed validation and was " +
			"not rendered. No coverage-change claim is made.</p>\n")
		return b.String()
	}
	b.WriteString("<ul>\n")
	fmt.Fprintf(&b, "<li>Planned rows: %d -&gt; %d; executed rows: %d -&gt; %d; coverage: %.1f%% -&gt; %.1f%%</li>\n",
		c.BaselinePlanned, c.CurrentPlanned, c.BaselineExecuted, c.CurrentExecuted,
		c.BaselineCoverage, c.CurrentCoverage)
	fmt.Fprintf(&b, "<li>Regressions: %d (new confirmed: %d); improvements: %d; ambiguous: %d; plan drift: %d</li>\n",
		c.Regressions, c.NewConfirmed, c.Improvements, c.Ambiguous, c.Drift)
	fmt.Fprintf(&b, "<li>Added rows: %d (untested: %d); removed rows: %d</li>\n",
		c.Added, c.AddedUntested, c.Removed)
	gate := esc(c.gateLine())
	gate = strings.Replace(gate, "**tripped**", "<strong>tripped</strong>", 1)
	fmt.Fprintf(&b, "<li>%s</li>\n", gate)
	b.WriteString("</ul>\n")
	if len(c.ChangeLines) > 0 {
		if total := c.Regressions + c.Improvements + c.Ambiguous +
			c.Drift + c.Added + c.Removed; len(c.ChangeLines) < total {
			fmt.Fprintf(&b, "<p>Row changes (priority order, showing %d of %d):</p>\n<ul>\n",
				len(c.ChangeLines), total)
		} else {
			b.WriteString("<p>Row changes (priority order):</p>\n<ul>\n")
		}
		for _, line := range c.ChangeLines {
			fmt.Fprintf(&b, "<li>%s</li>\n", esc(line))
		}
		b.WriteString("</ul>\n")
	}
	fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(coverageDiffHonesty))
	return b.String()
}
