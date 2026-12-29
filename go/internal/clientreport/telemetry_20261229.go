package clientreport

import (
	"fmt"
	"html"
	"strings"
)

// TelemetrySummary is telemetry-bola (CLI 203) accounting
// in a client report. Caller converts after
// telemetrybola.ParseReport validation.
type TelemetrySummary struct {
	Total           int
	Violations      int
	ReadViolations  int
	StateChanging   int
	ExpectedOwn     int
	ExpectedShared  int
	Public          int
	Refused         int
	Inconclusive    int
	DistinctReaders int
	DistinctOwners  int
	EnumFlagged     int
	ViolationLines  []string
	GateTripped     bool
	GateReasons     []string
}

func (c *TelemetrySummary) validate() error {
	if c == nil {
		return nil
	}
	if c.Total < 0 || c.Total > 100000 {
		return fmt.Errorf("telemetry summary total out of range")
	}
	for name, v := range map[string]int{
		"violations": c.Violations, "read": c.ReadViolations, "state_changing": c.StateChanging,
		"own": c.ExpectedOwn, "shared": c.ExpectedShared, "public": c.Public,
		"refused": c.Refused, "inconclusive": c.Inconclusive,
		"readers": c.DistinctReaders, "owners": c.DistinctOwners, "enum_flagged": c.EnumFlagged} {
		if v < 0 || v > 100000 {
			return fmt.Errorf("telemetry summary %s out of bounds", name)
		}
	}
	if c.ReadViolations+c.StateChanging != c.Violations {
		return fmt.Errorf("telemetry summary read+state-changing disagrees with violations")
	}
	if c.Violations+c.ExpectedOwn+c.ExpectedShared+c.Public+c.Refused+c.Inconclusive != c.Total {
		return fmt.Errorf("telemetry summary verdicts do not sum to total")
	}
	if c.DistinctReaders > c.Violations || c.DistinctOwners > c.Violations ||
		(c.Violations == 0 && (c.DistinctReaders != 0 || c.DistinctOwners != 0)) ||
		(c.Violations > 0 && (c.DistinctReaders == 0 || c.DistinctOwners == 0)) {
		return fmt.Errorf("telemetry summary distinct readers/owners disagree with violations")
	}
	if c.EnumFlagged > c.DistinctReaders {
		return fmt.Errorf("telemetry summary flagged enumeration exceeds violation readers")
	}
	if len(c.ViolationLines) > c.Violations {
		return fmt.Errorf("telemetry summary lists more violation lines than violations")
	}
	if c.GateTripped && len(c.GateReasons) == 0 {
		return fmt.Errorf("telemetry summary gate tripped without reasons")
	}
	if !c.GateTripped && len(c.GateReasons) > 0 {
		return fmt.Errorf("telemetry summary gate reasons without trip")
	}
	seen := map[string]bool{}
	for _, line := range append(append([]string{}, c.ViolationLines...), c.GateReasons...) {
		// Scrubbed key (2026-12-29c): lines differing only
		// in a credential value print identically.
		key := dupLineKey(line)
		if key == "" || seen[key] {
			return fmt.Errorf("telemetry summary empty or duplicated line")
		}
		seen[key] = true
	}
	return nil
}
func copyTelemetry(in *TelemetrySummary) *TelemetrySummary {
	if in == nil {
		return nil
	}
	out := *in
	out.ViolationLines = scrubLines(in.ViolationLines)
	out.GateReasons = scrubLines(in.GateReasons)
	return &out
}

const telemetryHonesty = "Telemetry behind this section is operator-supplied access, authentication and ownership records; " +
	"their authenticity is not verified by this report and a violation label is not an evidence pack — replay proof carries the finding. " +
	"Unknown session or object rows are inconclusive, never violations and never clean. " +
	"Absence of a violation row is not proof of authorisation."

func renderTelemetryMD(c *TelemetrySummary) string {
	var b strings.Builder
	b.WriteString("## Passive telemetry BOLA join (telemetry-bola)\n\n")
	if err := c.validate(); err != nil {
		b.WriteString("Telemetry summary omitted: it failed validation and was not rendered. No telemetry claim is made.\n\n")
		return b.String()
	}
	fmt.Fprintf(&b, "- Access rows: %d; violations: %d (read %d, state-changing %d); expected own/shared/public: %d/%d/%d; refused: %d; inconclusive: %d\n",
		c.Total, c.Violations, c.ReadViolations, c.StateChanging, c.ExpectedOwn, c.ExpectedShared, c.Public, c.Refused, c.Inconclusive)
	fmt.Fprintf(&b, "- Distinct violation readers/owners: %d/%d; enumeration-flagged readers: %d\n", c.DistinctReaders, c.DistinctOwners, c.EnumFlagged)
	if c.GateTripped {
		fmt.Fprintf(&b, "- Gate: **tripped** — %s\n", inline(strings.Join(c.GateReasons, "; ")))
	}
	if len(c.ViolationLines) > 0 {
		b.WriteString("\nViolation rows:\n\n")
		for _, l := range c.ViolationLines {
			fmt.Fprintf(&b, "- %s\n", inline(l))
		}
	}
	b.WriteString("\n" + telemetryHonesty + "\n\n")
	return b.String()
}
func renderTelemetryHTML(c *TelemetrySummary) string {
	var b strings.Builder
	b.WriteString("<h2 id=\"telemetry-heading\">Passive telemetry BOLA join (telemetry-bola)</h2>\n")
	if err := c.validate(); err != nil {
		b.WriteString("<p>Telemetry summary omitted: it failed validation and was not rendered. No telemetry claim is made.</p>\n")
		return b.String()
	}
	b.WriteString("<ul>\n")
	fmt.Fprintf(&b, "<li>Access rows: %d; violations: %d (read %d, state-changing %d); expected own/shared/public: %d/%d/%d; refused: %d; inconclusive: %d</li>\n",
		c.Total, c.Violations, c.ReadViolations, c.StateChanging, c.ExpectedOwn, c.ExpectedShared, c.Public, c.Refused, c.Inconclusive)
	fmt.Fprintf(&b, "<li>Distinct violation readers/owners: %d/%d; enumeration-flagged readers: %d</li>\n", c.DistinctReaders, c.DistinctOwners, c.EnumFlagged)
	if c.GateTripped {
		fmt.Fprintf(&b, "<li>Gate: <strong>tripped</strong> — %s</li>\n", esc(strings.Join(c.GateReasons, "; ")))
	}
	b.WriteString("</ul>\n")
	if len(c.ViolationLines) > 0 {
		b.WriteString("<p>Violation rows:</p>\n<ul>\n")
		for _, l := range c.ViolationLines {
			fmt.Fprintf(&b, "<li>%s</li>\n", esc(l))
		}
		b.WriteString("</ul>\n")
	}
	fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(telemetryHonesty))
	return b.String()
}
