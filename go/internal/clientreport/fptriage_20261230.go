package clientreport

import (
	"fmt"
	"html"
	"strconv"
	"strings"
	"unicode/utf8"
)

// FPTriageSummary is fp-triage (CLI 204) accounting in
// a client report. Caller converts after
// fptriage.ParseReport validation.
type FPTriageSummary struct {
	Total          int
	Confirmed      int
	StateChanging  int
	Public         int
	EmptyRedacted  int
	SessionAlias   int
	Enforced       int
	Inconclusive   int
	ConfirmedLines []string
	GateTripped    bool
	GateReasons    []string
}

func (c *FPTriageSummary) validate() error {
	if c == nil {
		return nil
	}
	if c.Total < 1 || c.Total > 10000 {
		return fmt.Errorf("fp triage summary total out of range")
	}
	for name, v := range map[string]int{
		"confirmed": c.Confirmed, "state_changing": c.StateChanging,
		"public": c.Public, "empty": c.EmptyRedacted, "alias": c.SessionAlias,
		"enforced": c.Enforced, "inconclusive": c.Inconclusive} {
		if v < 0 || v > 10000 {
			return fmt.Errorf("fp triage summary %s out of bounds", name)
		}
	}
	if c.StateChanging > c.Confirmed {
		return fmt.Errorf("fp triage state-changing exceeds confirmed")
	}
	if c.Confirmed+c.Public+c.EmptyRedacted+c.SessionAlias+c.Enforced+c.Inconclusive != c.Total {
		return fmt.Errorf("fp triage verdicts do not sum to total")
	}
	if len(c.ConfirmedLines) > c.Confirmed {
		return fmt.Errorf("fp triage lists more confirmed lines than confirmed")
	}
	if c.GateTripped != (len(c.GateReasons) > 0) {
		return fmt.Errorf("fp triage gate inconsistent")
	}
	// Adversarial lane C 2026-12-30: the producer emits
	// at most 3 gate reasons and labels of at most 512
	// bytes (cmd confirmed lines join three such labels);
	// far more, an over-long line, or invalid UTF-8 is
	// not a real fp-triage summary and must not blow up
	// or corrupt the client report. 8 reasons / 4096
	// bytes leave headroom without admitting abuse.
	if len(c.GateReasons) > 8 {
		return fmt.Errorf("fp triage too many gate reasons")
	}
	seen := map[string]bool{}
	for _, line := range append(append([]string{}, c.ConfirmedLines...), c.GateReasons...) {
		if len(line) > 4096 || !utf8.ValidString(line) {
			return fmt.Errorf("fp triage line too long or not UTF-8")
		}
		// Whitespace-collapsed scrubbed key: "row one"
		// beside "row \t one" renders as the same row
		// twice in both MD and HTML.
		key := strings.Join(strings.Fields(dupLineKey(line)), " ")
		if key == "" || seen[key] {
			return fmt.Errorf("fp triage empty or duplicated line")
		}
		seen[key] = true
	}
	// Gate reasons the producer emits must agree with
	// the counts beside them; a tripped gate claiming a
	// confirmed leak / inconclusive / excess the counts
	// deny is a contradictory client claim. Unknown
	// reasons stay allowed (operator annotation), known
	// forms are checked under case/whitespace folding.
	for _, reason := range c.GateReasons {
		norm := strings.ToLower(strings.Join(strings.Fields(scrub(reason)), " "))
		switch {
		case norm == "confirmed_leak present":
			if c.Confirmed == 0 {
				return fmt.Errorf("fp triage gate reason contradicts counts")
			}
		case norm == "inconclusive present":
			if c.Inconclusive == 0 {
				return fmt.Errorf("fp triage gate reason contradicts counts")
			}
		case strings.HasPrefix(norm, "confirmed_leak ") && strings.Contains(norm, " exceeds max"):
			f := strings.Fields(norm)
			n, errN := strconv.Atoi(f[1])
			m, errM := 0, error(nil)
			if len(f) == 5 {
				m, errM = strconv.Atoi(f[4])
			}
			if len(f) != 5 || f[2] != "exceeds" || f[3] != "max" ||
				errN != nil || errM != nil || n != c.Confirmed || m < 0 || n <= m {
				return fmt.Errorf("fp triage gate reason contradicts counts")
			}
		}
	}
	return nil
}
func copyFPTriage(in *FPTriageSummary) *FPTriageSummary {
	if in == nil {
		return nil
	}
	out := *in
	out.ConfirmedLines = scrubLines(in.ConfirmedLines)
	out.GateReasons = scrubLines(in.GateReasons)
	return &out
}

const fpTriageHonesty = "False-positive triage behind this section uses operator-supplied recorded responses; " +
	"their authenticity is not verified by this report and a confirmed_leak label is not an evidence pack — replay proof carries the finding. " +
	"Inconclusive is never clean, and a false-positive class describes these records, not every object on the endpoint."

func renderFPTriageMD(c *FPTriageSummary) string {
	var b strings.Builder
	b.WriteString("## False-positive triage (fp-triage)\n\n")
	if err := c.validate(); err != nil {
		b.WriteString("FP triage summary omitted: it failed validation and was not rendered. No triage claim is made.\n\n")
		return b.String()
	}
	fmt.Fprintf(&b, "- Cases: %d; confirmed leaks: %d (state-changing %d); false positives public/empty-redacted/session-alias: %d/%d/%d; enforced: %d; inconclusive: %d\n",
		c.Total, c.Confirmed, c.StateChanging, c.Public, c.EmptyRedacted, c.SessionAlias, c.Enforced, c.Inconclusive)
	if c.GateTripped {
		fmt.Fprintf(&b, "- Gate: **tripped** — %s\n", inline(strings.Join(c.GateReasons, "; ")))
	}
	if len(c.ConfirmedLines) > 0 {
		// Cmd lists at most 50 rows; a subset must say so.
		if len(c.ConfirmedLines) < c.Confirmed {
			fmt.Fprintf(&b, "\nConfirmed rows (showing %d of %d):\n\n", len(c.ConfirmedLines), c.Confirmed)
		} else {
			b.WriteString("\nConfirmed rows:\n\n")
		}
		for _, l := range c.ConfirmedLines {
			fmt.Fprintf(&b, "- %s\n", inline(l))
		}
	}
	b.WriteString("\n" + fpTriageHonesty + "\n\n")
	return b.String()
}
func renderFPTriageHTML(c *FPTriageSummary) string {
	var b strings.Builder
	b.WriteString("<h2 id=\"fp-triage-heading\">False-positive triage (fp-triage)</h2>\n")
	if err := c.validate(); err != nil {
		b.WriteString("<p>FP triage summary omitted: it failed validation and was not rendered. No triage claim is made.</p>\n")
		return b.String()
	}
	b.WriteString("<ul>\n")
	fmt.Fprintf(&b, "<li>Cases: %d; confirmed leaks: %d (state-changing %d); false positives public/empty-redacted/session-alias: %d/%d/%d; enforced: %d; inconclusive: %d</li>\n",
		c.Total, c.Confirmed, c.StateChanging, c.Public, c.EmptyRedacted, c.SessionAlias, c.Enforced, c.Inconclusive)
	if c.GateTripped {
		fmt.Fprintf(&b, "<li>Gate: <strong>tripped</strong> — %s</li>\n", esc(strings.Join(c.GateReasons, "; ")))
	}
	b.WriteString("</ul>\n")
	if len(c.ConfirmedLines) > 0 {
		if len(c.ConfirmedLines) < c.Confirmed {
			fmt.Fprintf(&b, "<p>Confirmed rows (showing %d of %d):</p>\n<ul>\n", len(c.ConfirmedLines), c.Confirmed)
		} else {
			b.WriteString("<p>Confirmed rows:</p>\n<ul>\n")
		}
		for _, l := range c.ConfirmedLines {
			fmt.Fprintf(&b, "<li>%s</li>\n", esc(l))
		}
		b.WriteString("</ul>\n")
	}
	fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(fpTriageHonesty))
	return b.String()
}
