package clientreport

import (
	"fmt"
	"html"
	"math"
	"strings"
	"unicode/utf8"
)

// CoverageTrendSummary is perm-trend (CLI 202) accounting
// in a client report. Caller converts after
// permtrend.ParseTrend validation.
type CoverageTrendSummary struct {
	Snapshots          int
	FinalCoverage      float64
	MinCoverage        float64
	MaxCoverage        float64
	CoverageDrops      int
	Sawtooth           bool
	Regressions        int
	Improvements       int
	NewConfirmed       int
	FlappingRows       int
	ConfirmedFlaps     int
	CoverageFlaps      int
	EverConfirmed      int
	FinalConfirmed     int
	StateChangingEver  int
	StateChangingFinal int
	GateEvaluated      []string
	GateTripped        bool
	GateReasons        []string
	FlapLines          []string
}

func (c *CoverageTrendSummary) validate() error {
	if c == nil {
		return nil
	}
	if c.Snapshots < 3 || c.Snapshots > 52 {
		return fmt.Errorf("coverage trend summary snapshot count out of range")
	}
	for name, v := range map[string]int{
		"coverage_drops": c.CoverageDrops, "regressions": c.Regressions, "improvements": c.Improvements,
		"new_confirmed": c.NewConfirmed, "flapping": c.FlappingRows, "confirmed_flaps": c.ConfirmedFlaps,
		"coverage_flaps": c.CoverageFlaps, "ever_confirmed": c.EverConfirmed, "final_confirmed": c.FinalConfirmed,
		"state_changing_ever": c.StateChangingEver, "state_changing_final": c.StateChangingFinal} {
		if v < 0 || v > 1000000 {
			return fmt.Errorf("coverage trend summary %s out of bounds", name)
		}
	}
	if c.CoverageDrops > c.Snapshots-1 {
		return fmt.Errorf("coverage trend summary drops exceed steps")
	}
	// FlappingRows is the union of the two flap kinds
	// (review 2026-12-28b): each kind fits inside it and
	// their sum covers it.
	if c.ConfirmedFlaps > c.FlappingRows || c.CoverageFlaps > c.FlappingRows ||
		c.FlappingRows > c.ConfirmedFlaps+c.CoverageFlaps {
		return fmt.Errorf("coverage trend summary flap kinds disagree with flapping rows")
	}
	if len(c.FlapLines) > c.FlappingRows {
		return fmt.Errorf("coverage trend summary lists more flap lines than flapping rows")
	}
	// Sawtooth is drop-then-rise; it cannot hold with no
	// drop (review 2026-12-28b).
	if c.Sawtooth && c.CoverageDrops == 0 {
		return fmt.Errorf("coverage trend summary sawtooth without a coverage drop")
	}
	// Final confirmed is a subset of ever confirmed
	// (review 2026-12-28b; this was an empty if block).
	if c.FinalConfirmed > c.EverConfirmed {
		return fmt.Errorf("coverage trend summary final confirmed exceeds ever confirmed")
	}
	if c.StateChangingEver > c.EverConfirmed || c.StateChangingFinal > c.FinalConfirmed {
		return fmt.Errorf("coverage trend summary state-changing exceeds confirmed")
	}
	// Second pass (review 2026-12-28b): state-changing
	// final is a subset of state-changing ever, and a
	// confirmed-flap row was by definition ever confirmed.
	if c.StateChangingFinal > c.StateChangingEver {
		return fmt.Errorf("coverage trend summary state-changing final exceeds state-changing ever")
	}
	if c.ConfirmedFlaps > c.EverConfirmed {
		return fmt.Errorf("coverage trend summary confirmed flaps exceed ever confirmed")
	}
	for _, pct := range []float64{c.FinalCoverage, c.MinCoverage, c.MaxCoverage} {
		if math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 || pct > 100 {
			return fmt.Errorf("coverage trend summary percent outside 0-100")
		}
	}
	if c.MinCoverage > c.FinalCoverage+1e-9 || c.FinalCoverage > c.MaxCoverage+1e-9 || c.MinCoverage > c.MaxCoverage+1e-9 {
		return fmt.Errorf("coverage trend summary min/final/max inconsistent")
	}
	// Coverage shape vs drops (review 2026-12-28b): no
	// drops means non-decreasing, so final is the max;
	// a drop at every step ends at the min; sawtooth
	// needs a rise step beside a drop; equal min/max
	// means no drop happened at all.
	if c.CoverageDrops == 0 && c.FinalCoverage < c.MaxCoverage-1e-9 {
		return fmt.Errorf("coverage trend summary final below max without a coverage drop")
	}
	if c.CoverageDrops == c.Snapshots-1 && c.FinalCoverage > c.MinCoverage+1e-9 {
		return fmt.Errorf("coverage trend summary final above min though every step dropped")
	}
	if c.Sawtooth && c.CoverageDrops > c.Snapshots-2 {
		return fmt.Errorf("coverage trend summary sawtooth without a rise step")
	}
	if c.CoverageDrops > 0 && c.MaxCoverage-c.MinCoverage <= 1e-9 {
		return fmt.Errorf("coverage trend summary drop beside equal min and max coverage")
	}
	seen := map[string]bool{}
	for _, name := range c.GateEvaluated {
		if seen[name] {
			return fmt.Errorf("coverage trend summary repeats a gate name")
		}
		seen[name] = true
		switch name {
		case "fail-on-flap", "fail-on-any-regression", "fail-on-coverage-drop", "fail-on-final-confirmed", "min-final-coverage":
		default:
			return fmt.Errorf("coverage trend summary unknown gate name")
		}
		if !c.GateTripped {
			if name == "fail-on-flap" && c.FlappingRows > 0 || name == "fail-on-any-regression" && c.Regressions > 0 ||
				name == "fail-on-coverage-drop" && c.CoverageDrops > 0 || name == "fail-on-final-confirmed" && c.FinalConfirmed > 0 {
				return fmt.Errorf("coverage trend summary gate claims pass beside counts that trip it")
			}
		}
	}
	if c.GateTripped && (len(c.GateEvaluated) == 0 || len(c.GateReasons) == 0) {
		return fmt.Errorf("coverage trend summary gate tripped without evaluation/reasons")
	}
	if !c.GateTripped && len(c.GateReasons) > 0 {
		return fmt.Errorf("coverage trend summary gate reasons without trip")
	}
	if len(c.GateReasons) > len(c.GateEvaluated) {
		return fmt.Errorf("coverage trend summary gate reasons exceed evaluated gates")
	}
	seenLine := map[string]bool{}
	for _, line := range append(append([]string{}, c.GateReasons...), c.FlapLines...) {
		if strings.TrimSpace(line) == "" {
			return fmt.Errorf("coverage trend summary empty line")
		}
		if len(line) > 16384 || !utf8.ValidString(line) {
			return fmt.Errorf("coverage trend summary line exceeds the line bound")
		}
		// Trimmed comparison (lane D 2026-12-29):
		// rendering trims padding, so a padded copy is
		// the same line listed twice.
		key := dupLineKey(line)
		if seenLine[key] {
			return fmt.Errorf("coverage trend summary lists a line twice")
		}
		seenLine[key] = true
	}
	// Flap lines carry their kind prefix from the
	// perm-trend conversion; a [confirmed] line beside
	// zero confirmed flaps (or the coverage mirror, or
	// no prefix at all) is an impossible listing.
	confirmedLines, coverageLines := 0, 0
	for _, line := range c.FlapLines {
		switch {
		case strings.HasPrefix(line, "[confirmed] "):
			confirmedLines++
		case strings.HasPrefix(line, "[coverage] "):
			coverageLines++
		default:
			return fmt.Errorf("coverage trend summary flap line has no kind prefix")
		}
	}
	if confirmedLines > c.ConfirmedFlaps || coverageLines > c.CoverageFlaps {
		return fmt.Errorf("coverage trend summary flap lines exceed their flap kind")
	}
	return c.validateGateReasons()
}
func copyCoverageTrend(in *CoverageTrendSummary) *CoverageTrendSummary {
	if in == nil {
		return nil
	}
	out := *in
	out.GateEvaluated = scrubLines(in.GateEvaluated)
	out.GateReasons = scrubLines(in.GateReasons)
	out.FlapLines = scrubLines(in.FlapLines)
	return &out
}
func scrubLines(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = scrub(strings.TrimSpace(s))
	}
	return out
}

const coverageTrendHonesty = "Snapshots behind this trend are operator-supplied records in the order given; " +
	"their authenticity and chronological order are not verified by this report; evidence packs carry the proof. " +
	"Plan coverage is not app coverage. Absent is not fixed, not_confirmed is not proof of remediation, and a " +
	"flapping row is recorded-verdict instability, not proof a bug returned. A rising endpoint is not a clean bill of health."

func (c *CoverageTrendSummary) gateLine() string {
	if len(c.GateEvaluated) == 0 {
		return "Gate: not evaluated (informational trend)."
	}
	if c.GateTripped {
		return "Gate: **tripped** — " + strings.Join(c.GateReasons, "; ") + "."
	}
	return "Gate: pass (" + strings.Join(c.GateEvaluated, ", ") + ")."
}
func renderCoverageTrendMD(c *CoverageTrendSummary) string {
	var b strings.Builder
	b.WriteString("## Coverage trend across snapshots (perm-trend)\n\n")
	if err := c.validate(); err != nil {
		b.WriteString("Coverage trend summary omitted: it failed validation and was not rendered. No trend claim is made.\n\n")
		return b.String()
	}
	fmt.Fprintf(&b, "- Snapshots: %d; coverage final %.1f%% (min %.1f%%, max %.1f%%); drops: %d; sawtooth: %v\n", c.Snapshots, c.FinalCoverage, c.MinCoverage, c.MaxCoverage, c.CoverageDrops, c.Sawtooth)
	fmt.Fprintf(&b, "- Regressions (never netted): %d; improvements: %d; new confirmed: %d\n", c.Regressions, c.Improvements, c.NewConfirmed)
	fmt.Fprintf(&b, "- Flapping rows: %d (confirmed %d, coverage %d); ever confirmed: %d; final confirmed: %d; state-changing ever/final: %d/%d\n", c.FlappingRows, c.ConfirmedFlaps, c.CoverageFlaps, c.EverConfirmed, c.FinalConfirmed, c.StateChangingEver, c.StateChangingFinal)
	fmt.Fprintf(&b, "- %s\n", inline(c.gateLine()))
	if len(c.FlapLines) > 0 {
		if len(c.FlapLines) < c.FlappingRows {
			fmt.Fprintf(&b, "\nFlapping rows (showing %d of %d):\n\n",
				len(c.FlapLines), c.FlappingRows)
		} else {
			b.WriteString("\nFlapping rows:\n\n")
		}
		for _, l := range c.FlapLines {
			fmt.Fprintf(&b, "- %s\n", inline(l))
		}
	}
	b.WriteString("\n" + coverageTrendHonesty + "\n\n")
	return b.String()
}
func renderCoverageTrendHTML(c *CoverageTrendSummary) string {
	var b strings.Builder
	b.WriteString("<h2 id=\"coverage-trend-heading\">Coverage trend across snapshots (perm-trend)</h2>\n")
	if err := c.validate(); err != nil {
		b.WriteString("<p>Coverage trend summary omitted: it failed validation and was not rendered. No trend claim is made.</p>\n")
		return b.String()
	}
	b.WriteString("<ul>\n")
	fmt.Fprintf(&b, "<li>Snapshots: %d; coverage final %.1f%% (min %.1f%%, max %.1f%%); drops: %d; sawtooth: %v</li>\n", c.Snapshots, c.FinalCoverage, c.MinCoverage, c.MaxCoverage, c.CoverageDrops, c.Sawtooth)
	fmt.Fprintf(&b, "<li>Regressions (never netted): %d; improvements: %d; new confirmed: %d</li>\n", c.Regressions, c.Improvements, c.NewConfirmed)
	fmt.Fprintf(&b, "<li>Flapping rows: %d (confirmed %d, coverage %d); ever confirmed: %d; final confirmed: %d; state-changing ever/final: %d/%d</li>\n", c.FlappingRows, c.ConfirmedFlaps, c.CoverageFlaps, c.EverConfirmed, c.FinalConfirmed, c.StateChangingEver, c.StateChangingFinal)
	gate := esc(c.gateLine())
	gate = strings.Replace(gate, "**tripped**", "<strong>tripped</strong>", 1)
	fmt.Fprintf(&b, "<li>%s</li>\n</ul>\n", gate)
	if len(c.FlapLines) > 0 {
		if len(c.FlapLines) < c.FlappingRows {
			fmt.Fprintf(&b, "<p>Flapping rows (showing %d of %d):</p>\n<ul>\n",
				len(c.FlapLines), c.FlappingRows)
		} else {
			b.WriteString("<p>Flapping rows:</p>\n<ul>\n")
		}
		for _, l := range c.FlapLines {
			fmt.Fprintf(&b, "<li>%s</li>\n", esc(l))
		}
		b.WriteString("</ul>\n")
	}
	fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(coverageTrendHonesty))
	return b.String()
}
