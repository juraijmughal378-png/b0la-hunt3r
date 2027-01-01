package clientreport

import (
	"fmt"
	"html"
	"strconv"
	"strings"
	"unicode"
)

// MutationAuditSummary is mutation-audit (CLI 206)
// accounting in a client report. Caller converts after
// mutationaudit.ParseReport validation. Listed lines
// (ConfirmedLine plus GateReasons) are aggregate-
// bounded in validate (maxSummaryListedBytes).
type MutationAuditSummary struct {
	Total             int
	Confirmed         int
	Enforced          int
	SpecBehaviour     int
	AcceptedNoEffect  int
	AlreadyAccessible int
	Inconclusive      int
	ConfirmedLine     []string
	GateTripped       bool
	GateReasons       []string
}

func (c *MutationAuditSummary) validate() error {
	if c == nil {
		return nil
	}
	if c.Total < 1 || c.Total > 10000 {
		return fmt.Errorf("mutation audit summary total out of range")
	}
	sum := 0
	for name, v := range map[string]int{
		"confirmed": c.Confirmed, "enforced": c.Enforced, "spec": c.SpecBehaviour,
		"accepted": c.AcceptedNoEffect, "already": c.AlreadyAccessible, "inconclusive": c.Inconclusive} {
		if v < 0 || v > 10000 {
			return fmt.Errorf("mutation audit summary %s out of bounds", name)
		}
		sum += v
	}
	if sum != c.Total {
		return fmt.Errorf("mutation audit verdicts do not sum to total")
	}
	if len(c.ConfirmedLine) > c.Confirmed {
		return fmt.Errorf("mutation audit lists more confirmed lines than confirmed")
	}
	if c.GateTripped != (len(c.GateReasons) > 0) || len(c.GateReasons) > 3 {
		return fmt.Errorf("mutation audit gate inconsistent")
	}
	if err := checkSummaryLines("mutation audit", c.ConfirmedLine, c.GateReasons); err != nil {
		return err
	}
	// Gate reasons are a closed producer set (three
	// forms, each at most once). Lane C 2027-01-01: the
	// check runs on the folded identifier view, so a
	// disguised spelling a human still reads as the
	// claim (fullwidth, NBSP, colon/slash separators,
	// zero width, case/newline folding, combining
	// marks, homoglyphs) is held to the counts exactly
	// like the plain spelling, an invented reason is
	// not a producer reason, and the exceeds figures
	// must be the canonical decimal the producer emits
	// (no sign in any dash/plus spelling, no leading
	// zeros). Folding the raw reason, not the scrubbed
	// one: scrub strips zero-width characters, which
	// would erase the separator reading of
	// "confirmed<ZWSP>present" before it could be held
	// to the counts.
	seenGate := map[string]bool{}
	for _, reason := range c.GateReasons {
		folded := foldIdent(reason)
		foldedSep := foldIdentMode(reason, true)
		kind := ""
		switch {
		case folded == "confirmed_present" ||
			foldedSep == "confirmed_present":
			kind = "confirmed-present"
			if c.Confirmed == 0 {
				return fmt.Errorf("mutation audit gate reason contradicts counts")
			}
		case folded == "inconclusive_present" ||
			foldedSep == "inconclusive_present":
			kind = "inconclusive-present"
			if c.Inconclusive == 0 {
				return fmt.Errorf("mutation audit gate reason contradicts counts")
			}
		default:
			f := strings.Split(folded, "_")
			if len(f) != 5 || f[0] != "confirmed" || f[2] != "exceeds" || f[3] != "max" {
				f = strings.Split(foldedSep, "_")
			}
			if len(f) != 5 || f[0] != "confirmed" || f[2] != "exceeds" || f[3] != "max" ||
				strings.ContainsAny(reason, "+-\u00b1\u2010\u2011\u2012\u2013\u2014\u2015\u207b\u208b\u2212\ufe58\ufe63\uff0b\uff0d") ||
				decimalPointBeforeDigit(reason) {
				return fmt.Errorf("mutation audit gate reason is not a producer reason")
			}
			n, errN := strconv.Atoi(f[1])
			m, errM := strconv.Atoi(f[4])
			if errN != nil || errM != nil ||
				strconv.Itoa(n) != f[1] || strconv.Itoa(m) != f[4] ||
				n != c.Confirmed || m < 0 || n <= m {
				return fmt.Errorf("mutation audit gate reason contradicts counts")
			}
			kind = "confirmed-exceeds"
		}
		if seenGate[kind] {
			return fmt.Errorf("mutation audit gate reason repeated")
		}
		seenGate[kind] = true
	}
	return nil
}

// decimalPointBeforeDigit reports a decimal point
// spelling directly before a digit (".2", fullwidth
// point/digits included): folding would read the
// figure as the integer after the point, which is not
// the figure a reader sees. A trailing full stop after
// the figures is prose punctuation and stays allowed.
func decimalPointBeforeDigit(s string) bool {
	runes := []rune(s)
	for i, r := range runes {
		if (r == '.' || r == '\uff0e' || r == '\u2024') &&
			i+1 < len(runes) && unicode.IsDigit(runes[i+1]) {
			return true
		}
	}
	return false
}

func copyMutationAudit(in *MutationAuditSummary) *MutationAuditSummary {
	if in == nil {
		return nil
	}
	out := *in
	out.ConfirmedLine = scrubLines(in.ConfirmedLine)
	// Gate reasons are copied trimmed but not scrubbed:
	// scrub strips zero-width characters, erasing the
	// separator reading validation must hold to the
	// counts, and the closed producer set validate()
	// enforces in Build means no secret-bearing reason
	// can be stored (any extra token breaks the form).
	// Renderers scrub on output regardless.
	if in.GateReasons != nil {
		out.GateReasons = make([]string, len(in.GateReasons))
		for i, reason := range in.GateReasons {
			out.GateReasons[i] = strings.TrimSpace(reason)
		}
	}
	return &out
}

const mutationAuditHonesty = "Mutation audit behind this section uses operator-supplied recorded responses; " +
	"their authenticity is not verified by this report, confirmed means marker receipt or verified state effect in those records, " +
	"enforced/spec_behaviour/accepted_no_effect/already_accessible describe those records, not proof the endpoint is safe, and " +
	"inconclusive is not a pass."

func renderMutationAuditMD(c *MutationAuditSummary) string {
	var b strings.Builder
	b.WriteString("## Mutation audit (mutation-audit)\n\n")
	if err := c.validate(); err != nil {
		b.WriteString("Mutation audit summary omitted: it failed validation and was not rendered. No audit claim is made.\n\n")
		return b.String()
	}
	fmt.Fprintf(&b, "- Cases: %d; confirmed: %d; enforced: %d; spec_behaviour: %d; accepted_no_effect: %d; already_accessible: %d; inconclusive: %d\n",
		c.Total, c.Confirmed, c.Enforced, c.SpecBehaviour, c.AcceptedNoEffect, c.AlreadyAccessible, c.Inconclusive)
	if c.GateTripped {
		fmt.Fprintf(&b, "- Gate: **tripped** — %s\n", inline(strings.Join(c.GateReasons, "; ")))
	} else {
		// Absence of a trip is not a pass: the summary
		// does not say whether a gate was evaluated.
		b.WriteString("- Gate: no gate trip is recorded in the supplied summary; that is not a pass claim.\n")
	}
	if len(c.ConfirmedLine) > 0 {
		if len(c.ConfirmedLine) < c.Confirmed {
			fmt.Fprintf(&b, "\nConfirmed rows (showing %d of %d):\n\n", len(c.ConfirmedLine), c.Confirmed)
		} else {
			b.WriteString("\nConfirmed rows:\n\n")
		}
		for _, l := range c.ConfirmedLine {
			fmt.Fprintf(&b, "- %s\n", inline(l))
		}
	} else if c.Confirmed > 0 {
		fmt.Fprintf(&b, "\nConfirmed rows: none listed in the supplied summary (0 of %d).\n", c.Confirmed)
	}
	b.WriteString("\n" + mutationAuditHonesty + "\n\n")
	return b.String()
}

func renderMutationAuditHTML(c *MutationAuditSummary) string {
	var b strings.Builder
	b.WriteString("<h2 id=\"mutation-audit-heading\">Mutation audit (mutation-audit)</h2>\n")
	if err := c.validate(); err != nil {
		b.WriteString("<p>Mutation audit summary omitted: it failed validation and was not rendered. No audit claim is made.</p>\n")
		return b.String()
	}
	b.WriteString("<ul>\n")
	fmt.Fprintf(&b, "<li>Cases: %d; confirmed: %d; enforced: %d; spec_behaviour: %d; accepted_no_effect: %d; already_accessible: %d; inconclusive: %d</li>\n",
		c.Total, c.Confirmed, c.Enforced, c.SpecBehaviour, c.AcceptedNoEffect, c.AlreadyAccessible, c.Inconclusive)
	if c.GateTripped {
		fmt.Fprintf(&b, "<li>Gate: <strong>tripped</strong> — %s</li>\n", esc(strings.Join(c.GateReasons, "; ")))
	} else {
		b.WriteString("<li>Gate: no gate trip is recorded in the supplied summary; that is not a pass claim.</li>\n")
	}
	b.WriteString("</ul>\n")
	if len(c.ConfirmedLine) > 0 {
		if len(c.ConfirmedLine) < c.Confirmed {
			fmt.Fprintf(&b, "<p>Confirmed rows (showing %d of %d):</p>\n<ul>\n", len(c.ConfirmedLine), c.Confirmed)
		} else {
			b.WriteString("<p>Confirmed rows:</p>\n<ul>\n")
		}
		for _, l := range c.ConfirmedLine {
			fmt.Fprintf(&b, "<li>%s</li>\n", esc(l))
		}
		b.WriteString("</ul>\n")
	} else if c.Confirmed > 0 {
		fmt.Fprintf(&b, "<p>Confirmed rows: none listed in the supplied summary (0 of %d).</p>\n", c.Confirmed)
	}
	fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(mutationAuditHonesty))
	return b.String()
}
