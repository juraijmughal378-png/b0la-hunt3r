// Package report renders the unified signal roll-up as a
// client-readable Markdown report: the extra-session build
// of 2026-12-10, toward the Week 7 client-grade report.
//
// The commercial bar (2026-12-05) is a tool a security
// company would pay for, with findings carrying fix
// recommendations. Signals are not findings, so this
// report is explicit about that on its face: it is a
// triage report — what was observed in recorded traffic,
// why it deserves verification, and the fix to apply if
// the oracle confirms it. Loud signals first, grouped by
// module, with a summary table and the guardrails the
// traffic was collected under.
//
// Guardrails: pure and offline, deterministic output for
// the same inputs, inputs never mutated, and no secret
// values — every dynamic string is scrubbed before
// rendering (see scrub.go: canary markers, credentials,
// tokens and URL userinfo/query never reach the report,
// including encoded spellings), fields and lists are
// bounded with truncation stated, and markup injection
// from recorded-traffic-derived text is escaped.
package report

import (
	"fmt"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Meta carries the report header facts the caller knows.
type Meta struct {
	ExchangesScanned int
	SpecIncluded     bool
}

// Markdown renders the triage report.
func Markdown(found []signals.Signal, meta Meta) string {
	clean := prepare(found)
	var b strings.Builder

	b.WriteString("# B0LA-HUNT3R access-control triage report\n\n")
	b.WriteString("> Signals are not findings. Every item below is a deterministic shape\n")
	b.WriteString("> observed in recorded traffic that deserves verification; it becomes\n")
	b.WriteString("> a finding only when the oracle confirms it under the second-run\n")
	b.WriteString("> reproduction rule. Fixes are written for the confirmed case.\n\n")

	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "- Exchanges scanned: %d\n", clampCount(meta.ExchangesScanned))
	if meta.SpecIncluded {
		b.WriteString("- Spec-side inventories included: shadow, bulk\n")
	}
	fmt.Fprintf(&b, "- Signals: %d (%d loud)\n\n", clean.total, clean.loud)

	if clean.total == 0 {
		b.WriteString("Every inventory was quiet on these recordings. ")
		b.WriteString("That means no suspicious shape was visible in the recorded ")
		b.WriteString("traffic — not proof the target is safe.\n")
		return b.String()
	}

	b.WriteString("| Module | Signals |\n|---|---:|\n")
	for _, m := range clean.modules {
		fmt.Fprintf(&b, "| %s | %d |\n", mdEscape(m.name), m.count)
	}
	if clean.moreModules > 0 {
		fmt.Fprintf(&b, "| … (%d more modules) | %d |\n",
			clean.moreModules, clean.moreModuleSignals)
	}
	b.WriteString("\n## Signals (loudest first)\n\n")

	for _, s := range clean.signals {
		marker := ""
		if s.loud {
			marker = " **[loud]**"
		}
		fmt.Fprintf(&b, "### `%s` — %s%s\n\n", mdCodeEscape(s.subject), mdEscape(s.verdict), marker)
		fmt.Fprintf(&b, "- Module: `%s`\n", mdCodeEscape(s.module))
		fmt.Fprintf(&b, "- Observed: %s\n", mdEscape(s.detail))
		fmt.Fprintf(&b, "- Fix if confirmed: %s\n\n", mdEscape(s.remediation))
	}
	if clean.truncatedSignals > 0 {
		fmt.Fprintf(&b, "… and %d more %s not shown (report truncated at %d signals; "+
			"summary counts cover all %d).\n\n",
			clean.truncatedSignals, plural(clean.truncatedSignals, "signal", "signals"),
			maxSignalsRendered, clean.total)
	}

	b.WriteString("## Guardrails\n\n")
	b.WriteString("- Authorised targets and owned test accounts only.\n")
	b.WriteString("- Recorded traffic only; this report sent no requests.\n")
	b.WriteString("- Secret values are never printed; credentials are compared by hash.\n")
	b.WriteString("- Destructive and non-idempotent writes are excluded from any replay set.\n")
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// mdEscape neutralises Markdown/HTML injection from
// recorded-traffic-derived prose: a hostile target must
// not forge headings (fields are whitespace-collapsed in
// scrub.go, so none starts a line), loud markers, links,
// images, autolinks, emphasis or raw HTML in a client
// report. Intraword underscores (snake_case verdicts)
// are not emphasis in CommonMark and stay readable.
func mdEscape(s string) string {
	runes := []rune(s)
	var b strings.Builder
	b.Grow(len(s))
	for i, r := range runes {
		switch {
		case r == '&':
			b.WriteString("&amp;")
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '`':
			b.WriteByte('\'')
		case r == '[' || r == ']' || r == '|' || r == '*' || r == '~':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\\' && i+1 < len(runes) && isASCIIPunct(runes[i+1]):
			b.WriteString("\\\\")
		case r == '_' && underscoreAtBoundary(runes, i):
			b.WriteString("\\_")
		case r == ':' && i+2 < len(runes) && runes[i+1] == '/' && runes[i+2] == '/':
			// Break GFM autolinking of a bare URL in
			// prose: renders as "://" but does not link.
			b.WriteString(":\\")
		case r == 0:
			// consumed by the autolink break above
		case (r == 'w' || r == 'W') && hasWWWPrefix(runes, i):
			b.WriteString(string(runes[i : i+3]))
			b.WriteString("\\.")
			runes[i+1], runes[i+2], runes[i+3] = 0, 0, 0
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// mdCodeEscape neutralises a field rendered inside a
// Markdown code span (subject, module): the backtick
// that would close the span, raw HTML, and the link /
// table characters a renderer might still honour if the
// span is broken by a downstream tool.
func mdCodeEscape(s string) string {
	r := strings.NewReplacer(
		"`", "'", "<", "&lt;", ">", "&gt;",
		"[", "\\[", "]", "\\]", "|", "\\|",
	)
	return r.Replace(s)
}

func isASCIIPunct(r rune) bool {
	return (r >= '!' && r <= '/') || (r >= ':' && r <= '@') ||
		(r >= '[' && r <= '`') || (r >= '{' && r <= '~')
}

// underscoreAtBoundary reports whether the underscore at
// i could open or close emphasis (adjacent to start,
// end, whitespace or punctuation on either side).
func underscoreAtBoundary(runes []rune, i int) bool {
	prevBoundary := i == 0 || !isWordRune(runes[i-1])
	nextBoundary := i+1 == len(runes) || !isWordRune(runes[i+1])
	return prevBoundary || nextBoundary
}

func isWordRune(r rune) bool {
	return r == '_' || (r >= '0' && r <= '9') ||
		(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r > 127
}

// hasWWWPrefix reports whether runes[i:] starts a bare
// "www." autolink at a word boundary.
func hasWWWPrefix(runes []rune, i int) bool {
	if i+3 >= len(runes) || runes[i+3] != '.' {
		return false
	}
	if i > 0 && isWordRune(runes[i-1]) {
		return false
	}
	return (runes[i] == 'w' || runes[i] == 'W') &&
		(runes[i+1] == 'w' || runes[i+1] == 'W') &&
		(runes[i+2] == 'w' || runes[i+2] == 'W')
}
