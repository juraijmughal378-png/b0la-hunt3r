package clientreport

import (
	"fmt"
	"html"
	"strconv"
	"strings"
	"unicode/utf8"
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
	// Wave3 lane C: parity with the fp-triage/norm-audit
	// summaries — bounded, UTF-8 lines, and gate reasons
	// held to the producer's closed set against the
	// counts beside them. Previously any gate text
	// ("999 violation row(s) recorded" beside 1
	// violation, or a megabyte line) rendered as a
	// client claim.
	if len(c.GateReasons) > c.EnumFlagged+3 {
		return fmt.Errorf("telemetry summary too many gate reasons")
	}
	seen := map[string]bool{}
	for _, line := range append(append([]string{}, c.ViolationLines...), c.GateReasons...) {
		if len(line) > 4096 || !utf8.ValidString(line) {
			return fmt.Errorf("telemetry summary line too long or not UTF-8")
		}
		// Scrubbed key (2026-12-29c): lines differing only
		// in a credential value print identically.
		key := dupLineKey(line)
		if key == "" || seen[key] {
			return fmt.Errorf("telemetry summary empty or duplicated line")
		}
		seen[key] = true
	}
	enumReasons := 0
	seenKind := map[string]bool{}
	seenReader := map[string]bool{}
	for _, reason := range c.GateReasons {
		norm := strings.ToLower(strings.Join(strings.Fields(scrub(reason)), " "))
		f := strings.Fields(norm)
		kind := ""
		canonicalInt := func(tok string) (int, bool) {
			n, err := strconv.Atoi(tok)
			return n, err == nil && strconv.Itoa(n) == tok
		}
		switch {
		case len(f) == 4 && f[1] == "violation" && f[2] == "row(s)" && f[3] == "recorded":
			kind = "violations"
			if n, ok := canonicalInt(f[0]); !ok || n != c.Violations || n == 0 {
				return fmt.Errorf("telemetry summary gate reason contradicts counts")
			}
		case len(f) == 5 && f[1] == "state-changing" && f[2] == "violation" &&
			f[3] == "row(s)" && f[4] == "recorded":
			kind = "state-changing"
			if n, ok := canonicalInt(f[0]); !ok || n != c.StateChanging || n == 0 {
				return fmt.Errorf("telemetry summary gate reason contradicts counts")
			}
		case len(f) == 5 && f[0] == "violations" && f[2] == "exceed" && f[3] == "max":
			kind = "exceeds"
			n, okN := canonicalInt(f[1])
			m, okM := canonicalInt(f[4])
			if !okN || !okM || n != c.Violations || m < 0 || n <= m {
				return fmt.Errorf("telemetry summary gate reason contradicts counts")
			}
		case len(f) >= 10 && f[0] == "reader" &&
			f[len(f)-8] == "shows" && f[len(f)-7] == "a" &&
			f[len(f)-6] == "sequential" && f[len(f)-5] == "run" &&
			f[len(f)-4] == "of" && f[len(f)-2] == "object" &&
			f[len(f)-1] == "ids":
			// "reader <name> shows a sequential run of
			// <n> object ids": name may contain spaces.
			kind = "enumeration"
			n, ok := canonicalInt(f[len(f)-3])
			reader := strings.Join(f[1:len(f)-8], " ")
			if !ok || n < 5 || n > c.Violations ||
				c.EnumFlagged == 0 || reader == "" ||
				seenReader[reader] {
				return fmt.Errorf("telemetry summary gate reason contradicts counts")
			}
			seenReader[reader] = true
			enumReasons++
		default:
			return fmt.Errorf("telemetry summary gate reason is not a producer reason")
		}
		if kind != "enumeration" {
			if seenKind[kind] {
				return fmt.Errorf("telemetry summary gate reason repeated")
			}
			seenKind[kind] = true
		}
	}
	if enumReasons != 0 && enumReasons != c.EnumFlagged {
		return fmt.Errorf("telemetry summary enumeration gate reasons incomplete")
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
		if len(c.ViolationLines) < c.Violations {
			fmt.Fprintf(&b, "\nViolation rows (showing %d of %d):\n\n",
				len(c.ViolationLines), c.Violations)
		} else {
			b.WriteString("\nViolation rows:\n\n")
		}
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
		if len(c.ViolationLines) < c.Violations {
			fmt.Fprintf(&b, "<p>Violation rows (showing %d of %d):</p>\n<ul>\n",
				len(c.ViolationLines), c.Violations)
		} else {
			b.WriteString("<p>Violation rows:</p>\n<ul>\n")
		}
		for _, l := range c.ViolationLines {
			fmt.Fprintf(&b, "<li>%s</li>\n", esc(l))
		}
		b.WriteString("</ul>\n")
	}
	fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(telemetryHonesty))
	return b.String()
}
