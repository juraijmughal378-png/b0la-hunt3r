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
// the same inputs, no secret values (signal details are
// already value-free by module design), inputs never
// mutated.
package report

import (
	"fmt"
	"sort"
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
	var b strings.Builder
	loud := 0
	byModule := map[string]int{}
	for _, s := range found {
		if s.Loud {
			loud++
		}
		byModule[s.Module]++
	}

	b.WriteString("# B0LA-HUNT3R access-control triage report\n\n")
	b.WriteString("> Signals are not findings. Every item below is a deterministic shape\n")
	b.WriteString("> observed in recorded traffic that deserves verification; it becomes\n")
	b.WriteString("> a finding only when the oracle confirms it under the second-run\n")
	b.WriteString("> reproduction rule. Fixes are written for the confirmed case.\n\n")

	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "- Exchanges scanned: %d\n", meta.ExchangesScanned)
	if meta.SpecIncluded {
		b.WriteString("- Spec-side inventories included: shadow, bulk\n")
	}
	fmt.Fprintf(&b, "- Signals: %d (%d loud)\n\n", len(found), loud)

	if len(found) == 0 {
		b.WriteString("Every inventory was quiet on these recordings. ")
		b.WriteString("That means no suspicious shape was visible in the recorded ")
		b.WriteString("traffic — not proof the target is safe.\n")
		return b.String()
	}

	modules := make([]string, 0, len(byModule))
	for m := range byModule {
		modules = append(modules, m)
	}
	sort.Strings(modules)
	b.WriteString("| Module | Signals |\n|---|---:|\n")
	for _, m := range modules {
		fmt.Fprintf(&b, "| %s | %d |\n", mdEscape(m), byModule[m])
	}
	b.WriteString("\n## Signals (loudest first)\n\n")

	for _, s := range found {
		marker := ""
		if s.Loud {
			marker = " **[loud]**"
		}
		fmt.Fprintf(&b, "### `%s` — %s%s\n\n", mdEscape(s.Subject), mdEscape(s.Verdict), marker)
		fmt.Fprintf(&b, "- Module: `%s`\n", mdEscape(s.Module))
		fmt.Fprintf(&b, "- Observed: %s\n", mdEscape(s.Detail))
		fmt.Fprintf(&b, "- Fix if confirmed: %s\n\n", signals.Remediation(s.Module, s.Verdict))
	}

	b.WriteString("## Guardrails\n\n")
	b.WriteString("- Authorised targets and owned test accounts only.\n")
	b.WriteString("- Recorded traffic only; this report sent no requests.\n")
	b.WriteString("- Secret values are never printed; credentials are compared by hash.\n")
	b.WriteString("- Destructive and non-idempotent writes are excluded from any replay set.\n")
	return b.String()
}

// mdEscape neutralises Markdown/HTML injection from
// recorded-traffic-derived text: subjects and details
// come from target responses, so a hostile target must
// not forge headings, loud markers, links or raw HTML
// in a client report.
func mdEscape(s string) string {
	r := strings.NewReplacer(
		"\r\n", " ", "\n", " ", "\r", " ",
		"`", "'", "<", "&lt;", ">", "&gt;",
		"[", "\\[", "]", "\\]", "|", "\\|",
	)
	return r.Replace(s)
}
