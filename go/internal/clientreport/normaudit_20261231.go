package clientreport

import (
	"fmt"
	"html"
	"strconv"
	"strings"
	"unicode/utf8"
)

// NormAuditSummary is norm-audit (CLI 205) accounting in
// a client report. Caller converts after
// normaudit.ParseReport validation.
type NormAuditSummary struct {
	Total         int
	Dangerous     int
	Risky         int
	Safe          int
	Unexplained   int
	Inconclusive  int
	DangerousLine []string
	GateTripped   bool
	GateReasons   []string
}

func (c *NormAuditSummary) validate() error {
	if c == nil {
		return nil
	}
	if c.Total < 1 || c.Total > 10000 {
		return fmt.Errorf("norm audit summary total out of range")
	}
	for name, v := range map[string]int{
		"dangerous": c.Dangerous, "risky": c.Risky, "safe": c.Safe,
		"unexplained": c.Unexplained, "inconclusive": c.Inconclusive} {
		if v < 0 || v > 10000 {
			return fmt.Errorf("norm audit summary %s out of bounds", name)
		}
	}
	if c.Dangerous+c.Risky+c.Safe+c.Unexplained+c.Inconclusive != c.Total {
		return fmt.Errorf("norm audit verdicts do not sum to total")
	}
	if len(c.DangerousLine) > c.Dangerous {
		return fmt.Errorf("norm audit lists more dangerous lines than dangerous")
	}
	if c.GateTripped != (len(c.GateReasons) > 0) {
		return fmt.Errorf("norm audit gate inconsistent")
	}
	if len(c.GateReasons) > 8 {
		return fmt.Errorf("norm audit too many gate reasons")
	}
	seen := map[string]bool{}
	for _, line := range append(append([]string{}, c.DangerousLine...), c.GateReasons...) {
		if len(line) > 4096 || !utf8.ValidString(line) {
			return fmt.Errorf("norm audit line too long or not UTF-8")
		}
		key := strings.Join(strings.Fields(dupLineKey(line)), " ")
		if key == "" || seen[key] {
			return fmt.Errorf("norm audit empty or duplicated line")
		}
		seen[key] = true
	}
	// Gate reasons are a closed producer set (four forms,
	// each at most once). Lane B 2026-12-31: the check
	// runs on the folded identifier view, so a disguised
	// spelling a human still reads as the claim
	// (fullwidth, NBSP, colon/slash separators, zero
	// width, case/newline folding) is held to the counts
	// exactly like the plain spelling, an invented reason
	// is not a producer reason, and the exceeds figures
	// must be the canonical decimal the producer emits
	// (no sign, no leading zeros).
	seenGate := map[string]bool{}
	for _, reason := range c.GateReasons {
		folded := foldIdent(scrub(reason))
		foldedSep := foldIdentMode(scrub(reason), true)
		kind := ""
		switch {
		case folded == "dangerous_normalisation_present" ||
			foldedSep == "dangerous_normalisation_present":
			kind = "dangerous-present"
			if c.Dangerous == 0 {
				return fmt.Errorf("norm audit gate reason contradicts counts")
			}
		case folded == "risky_normalisation_present" ||
			foldedSep == "risky_normalisation_present":
			kind = "risky-present"
			if c.Risky == 0 {
				return fmt.Errorf("norm audit gate reason contradicts counts")
			}
		case folded == "unexplained_difference_present" ||
			foldedSep == "unexplained_difference_present":
			kind = "unexplained-present"
			if c.Unexplained == 0 {
				return fmt.Errorf("norm audit gate reason contradicts counts")
			}
		default:
			f := strings.Split(folded, "_")
			if len(f) != 6 || f[0] != "dangerous" || f[1] != "normalisation" ||
				f[3] != "exceeds" || f[4] != "max" ||
				strings.ContainsAny(reason, "+-") {
				return fmt.Errorf("norm audit gate reason is not a producer reason")
			}
			n, errN := strconv.Atoi(f[2])
			m, errM := strconv.Atoi(f[5])
			if errN != nil || errM != nil ||
				strconv.Itoa(n) != f[2] || strconv.Itoa(m) != f[5] ||
				n != c.Dangerous || m < 0 || n <= m {
				return fmt.Errorf("norm audit gate reason contradicts counts")
			}
			kind = "dangerous-exceeds"
		}
		if seenGate[kind] {
			return fmt.Errorf("norm audit gate reason repeated")
		}
		seenGate[kind] = true
	}
	return nil
}

func copyNormAudit(in *NormAuditSummary) *NormAuditSummary {
	if in == nil {
		return nil
	}
	out := *in
	out.DangerousLine = scrubLines(in.DangerousLine)
	out.GateReasons = scrubLines(in.GateReasons)
	return &out
}

const normAuditHonesty = "Normalisation audit behind this section uses operator-supplied recorded responses and ignore rules; " +
	"their authenticity is not verified by this report, similarity after normalisation never confirms a leak, and " +
	"safe_normalisation describes these records and rules, not proof the endpoint enforces authorisation."

func renderNormAuditMD(c *NormAuditSummary) string {
	var b strings.Builder
	b.WriteString("## Normalisation audit (norm-audit)\n\n")
	if err := c.validate(); err != nil {
		b.WriteString("Norm audit summary omitted: it failed validation and was not rendered. No audit claim is made.\n\n")
		return b.String()
	}
	fmt.Fprintf(&b, "- Cases: %d; dangerous: %d; risky: %d; safe: %d; unexplained: %d; inconclusive: %d\n",
		c.Total, c.Dangerous, c.Risky, c.Safe, c.Unexplained, c.Inconclusive)
	if c.GateTripped {
		fmt.Fprintf(&b, "- Gate: **tripped** — %s\n", inline(strings.Join(c.GateReasons, "; ")))
	}
	if len(c.DangerousLine) > 0 {
		if len(c.DangerousLine) < c.Dangerous {
			fmt.Fprintf(&b, "\nDangerous rows (showing %d of %d):\n\n", len(c.DangerousLine), c.Dangerous)
		} else {
			b.WriteString("\nDangerous rows:\n\n")
		}
		for _, l := range c.DangerousLine {
			fmt.Fprintf(&b, "- %s\n", inline(l))
		}
	}
	b.WriteString("\n" + normAuditHonesty + "\n\n")
	return b.String()
}

func renderNormAuditHTML(c *NormAuditSummary) string {
	var b strings.Builder
	b.WriteString("<h2 id=\"norm-audit-heading\">Normalisation audit (norm-audit)</h2>\n")
	if err := c.validate(); err != nil {
		b.WriteString("<p>Norm audit summary omitted: it failed validation and was not rendered. No audit claim is made.</p>\n")
		return b.String()
	}
	b.WriteString("<ul>\n")
	fmt.Fprintf(&b, "<li>Cases: %d; dangerous: %d; risky: %d; safe: %d; unexplained: %d; inconclusive: %d</li>\n",
		c.Total, c.Dangerous, c.Risky, c.Safe, c.Unexplained, c.Inconclusive)
	if c.GateTripped {
		fmt.Fprintf(&b, "<li>Gate: <strong>tripped</strong> — %s</li>\n", esc(strings.Join(c.GateReasons, "; ")))
	}
	b.WriteString("</ul>\n")
	if len(c.DangerousLine) > 0 {
		if len(c.DangerousLine) < c.Dangerous {
			fmt.Fprintf(&b, "<p>Dangerous rows (showing %d of %d):</p>\n<ul>\n", len(c.DangerousLine), c.Dangerous)
		} else {
			b.WriteString("<p>Dangerous rows:</p>\n<ul>\n")
		}
		for _, l := range c.DangerousLine {
			fmt.Fprintf(&b, "<li>%s</li>\n", esc(l))
		}
		b.WriteString("</ul>\n")
	}
	fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(normAuditHonesty))
	return b.String()
}
