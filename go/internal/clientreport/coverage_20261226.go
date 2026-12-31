package clientreport

import (
	"fmt"
	"html"
	"math"
	"strings"
	"unicode/utf8"
)

// CoverageSummary is the perm-coverage accounting
// (CLI 200) carried into a client report: how much of
// the planned role-pair permutation surface was
// actually executed, and what remains untested. Plain
// fields only — the caller converts from
// permcoverage.Report, so this package does not import
// the planner stack.
//
// Honesty: the executed record behind these numbers is
// operator-supplied and its authenticity is not
// verified by the report; plan coverage is not app
// coverage. Both statements render on the section.
type CoverageSummary struct {
	Planned         int
	ExecutedRows    int
	Untested        int
	CoveragePercent float64
	Confirmed       int
	Candidate       int
	NotConfirmed    int
	Inconclusive    int
	Demoted         int
	Conflicting     int
	ExpectedAccess  int
	UnknownExecs    int
	UntestableOps   int
	Complete        bool
	// UntestedRows lists untested planned rows in
	// priority order, pre-rendered one per line by the
	// caller (method path owner/accessed-as). Scrubbed
	// at Build like every other stored field.
	UntestedRows []string
}

// validate fails closed on arithmetic that cannot be
// real accounting: a hand-built summary must not render
// coverage the numbers do not support.
func (c *CoverageSummary) validate() error {
	if c == nil {
		return nil
	}
	for name, v := range map[string]int{
		"planned": c.Planned, "executed": c.ExecutedRows,
		"untested": c.Untested, "confirmed": c.Confirmed,
		"candidate": c.Candidate, "not_confirmed": c.NotConfirmed,
		"inconclusive": c.Inconclusive, "demoted": c.Demoted,
		"conflicting": c.Conflicting, "expected_access": c.ExpectedAccess,
		"unknown": c.UnknownExecs, "untestable": c.UntestableOps,
	} {
		if v < 0 {
			return fmt.Errorf("coverage summary %s is negative", name)
		}
	}
	if c.ExecutedRows+c.Untested != c.Planned {
		return fmt.Errorf("coverage summary executed+untested (%d+%d) != planned (%d)",
			c.ExecutedRows, c.Untested, c.Planned)
	}
	states := c.Confirmed + c.Candidate + c.NotConfirmed +
		c.Inconclusive + c.Demoted + c.Conflicting + c.ExpectedAccess
	if states != c.ExecutedRows {
		return fmt.Errorf("coverage summary states sum to %d, executed rows %d", states, c.ExecutedRows)
	}
	if c.Planned > 0 {
		want := float64(c.ExecutedRows) * 100 / float64(c.Planned)
		if diff := c.CoveragePercent - want; diff > 1e-9 || diff < -1e-9 {
			return fmt.Errorf("coverage percent %.1f does not match %d/%d", c.CoveragePercent, c.ExecutedRows, c.Planned)
		}
	} else if c.CoveragePercent != 0 {
		return fmt.Errorf("coverage percent set with no planned rows")
	}
	if math.IsNaN(c.CoveragePercent) || math.IsInf(c.CoveragePercent, 0) {
		return fmt.Errorf("coverage percent is not finite")
	}
	if len(c.UntestedRows) > c.Untested {
		return fmt.Errorf("coverage summary lists %d untested rows, untested count %d",
			len(c.UntestedRows), c.Untested)
	}
	// Compare trimmed (lane D 2026-12-29): rendering
	// trims padding, so " row" beside "row" is one row
	// listed twice, not two rows.
	seenRows := map[string]bool{}
	for _, row := range c.UntestedRows {
		// Wave3 lane C: sibling summaries (fp-triage,
		// norm-audit, telemetry) bound lines (16384 here:
		// permplan paths alone may reach 8192 bytes, so a
		// 4096 cap would refuse genuine producer rows)
		// bytes / valid UTF-8; coverage rows were
		// unbounded, so one hand-built megabyte or
		// invalid-UTF-8 row rendered into the client
		// report (and was mangled by JSON/HTML).
		if len(row) > 16384 || !utf8.ValidString(row) {
			return fmt.Errorf("coverage summary untested row exceeds the line bound")
		}
		key := dupLineKey(row)
		if key == "" {
			return fmt.Errorf("coverage summary lists an empty untested row")
		}
		if seenRows[key] {
			return fmt.Errorf("coverage summary lists an untested row twice")
		}
		seenRows[key] = true
	}
	wantComplete := c.Untested == 0 && c.Conflicting == 0 && c.UnknownExecs == 0 && c.Planned > 0
	if c.Complete != wantComplete {
		return fmt.Errorf("coverage summary complete flag disagrees with its counts")
	}
	for name, v := range map[string]int{
		"planned": c.Planned, "executed": c.ExecutedRows,
		"confirmed": c.Confirmed, "candidate": c.Candidate,
		"not_confirmed": c.NotConfirmed, "inconclusive": c.Inconclusive,
		"demoted": c.Demoted, "conflicting": c.Conflicting,
		"expected_access": c.ExpectedAccess,
		// Lane Y 2026-12-29b: unknown/untestable escaped
		// this bound, so MaxInt rendered beside a
		// one-row plan.
		"unknown": c.UnknownExecs, "untestable": c.UntestableOps,
		"untested": c.Untested,
	} {
		if v > 1000000 {
			return fmt.Errorf("coverage summary %s exceeds the accepted bound", name)
		}
	}
	return nil
}

func copyCoverage(in *CoverageSummary) *CoverageSummary {
	if in == nil {
		return nil
	}
	out := *in
	out.UntestedRows = make([]string, len(in.UntestedRows))
	for i, row := range in.UntestedRows {
		out.UntestedRows[i] = scrub(strings.TrimSpace(row))
	}
	return &out
}

const coverageHonesty = "The executed-results record behind this accounting is " +
	"operator-supplied and its authenticity is not verified by this report; " +
	"evidence packs carry the proof. Plan coverage is not app coverage: " +
	"untestable-by-swap operations and anything outside the spec are not " +
	"covered by this figure."

func renderCoverageMD(c *CoverageSummary) string {
	var b strings.Builder
	b.WriteString("## Permutation coverage (tested vs untested)\n\n")
	if err := c.validate(); err != nil {
		b.WriteString("Coverage summary omitted: it failed validation and was " +
			"not rendered. No coverage claim is made.\n\n")
		return b.String()
	}
	fmt.Fprintf(&b, "- Planned cross-identity rows: %d\n", c.Planned)
	fmt.Fprintf(&b, "- Executed rows: %d (%.1f%% of plan)\n", c.ExecutedRows, c.CoveragePercent)
	fmt.Fprintf(&b, "- Untested rows: %d\n", c.Untested)
	fmt.Fprintf(&b, "- Outcomes: confirmed %d, candidate %d, not confirmed %d, "+
		"inconclusive %d, demoted %d, conflicting %d, expected access %d\n",
		c.Confirmed, c.Candidate, c.NotConfirmed, c.Inconclusive,
		c.Demoted, c.Conflicting, c.ExpectedAccess)
	fmt.Fprintf(&b, "- Unknown executions (matching no planned row): %d\n", c.UnknownExecs)
	fmt.Fprintf(&b, "- Untestable-by-swap operations (outside the plan): %d\n", c.UntestableOps)
	if c.Complete {
		b.WriteString("- Complete: every planned row was executed and accounted.\n")
	} else if c.Planned == 0 {
		b.WriteString("- Complete: **no** — no planned rows were recorded.\n")
	} else {
		b.WriteString("- Complete: **no** — untested, conflicting or unknown rows remain.\n")
	}
	if len(c.UntestedRows) > 0 {
		// Lane J 2026-12-31: a partial list says so, as
		// the fp-triage section already does.
		if len(c.UntestedRows) < c.Untested {
			fmt.Fprintf(&b, "\nUntested planned rows (priority order, showing %d of %d):\n\n",
				len(c.UntestedRows), c.Untested)
		} else {
			b.WriteString("\nUntested planned rows (priority order):\n\n")
		}
		for _, row := range c.UntestedRows {
			fmt.Fprintf(&b, "- %s\n", inline(row))
		}
	}
	b.WriteString("\n" + coverageHonesty + "\n\n")
	return b.String()
}

func renderCoverageHTML(c *CoverageSummary) string {
	var b strings.Builder
	b.WriteString("<h2 id=\"coverage-heading\">Permutation coverage (tested vs untested)</h2>\n")
	if err := c.validate(); err != nil {
		b.WriteString("<p>Coverage summary omitted: it failed validation and was " +
			"not rendered. No coverage claim is made.</p>\n")
		return b.String()
	}
	b.WriteString("<ul>\n")
	fmt.Fprintf(&b, "<li>Planned cross-identity rows: %d</li>\n", c.Planned)
	fmt.Fprintf(&b, "<li>Executed rows: %d (%.1f%% of plan)</li>\n", c.ExecutedRows, c.CoveragePercent)
	fmt.Fprintf(&b, "<li>Untested rows: %d</li>\n", c.Untested)
	fmt.Fprintf(&b, "<li>Outcomes: confirmed %d, candidate %d, not confirmed %d, "+
		"inconclusive %d, demoted %d, conflicting %d, expected access %d</li>\n",
		c.Confirmed, c.Candidate, c.NotConfirmed, c.Inconclusive,
		c.Demoted, c.Conflicting, c.ExpectedAccess)
	fmt.Fprintf(&b, "<li>Unknown executions (matching no planned row): %d</li>\n", c.UnknownExecs)
	fmt.Fprintf(&b, "<li>Untestable-by-swap operations (outside the plan): %d</li>\n", c.UntestableOps)
	if c.Complete {
		b.WriteString("<li>Complete: every planned row was executed and accounted.</li>\n")
	} else if c.Planned == 0 {
		b.WriteString("<li>Complete: <strong>no</strong> — no planned rows were recorded.</li>\n")
	} else {
		b.WriteString("<li>Complete: <strong>no</strong> — untested, conflicting or unknown rows remain.</li>\n")
	}
	b.WriteString("</ul>\n")
	if len(c.UntestedRows) > 0 {
		if len(c.UntestedRows) < c.Untested {
			fmt.Fprintf(&b, "<p>Untested planned rows (priority order, showing %d of %d):</p>\n<ul>\n",
				len(c.UntestedRows), c.Untested)
		} else {
			b.WriteString("<p>Untested planned rows (priority order):</p>\n<ul>\n")
		}
		for _, row := range c.UntestedRows {
			fmt.Fprintf(&b, "<li>%s</li>\n", esc(row))
		}
		b.WriteString("</ul>\n")
	}
	fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(coverageHonesty))
	return b.String()
}
