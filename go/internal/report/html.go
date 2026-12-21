package report

import (
	"fmt"
	"html"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Calibration carries one labelled calibration scorecard row
// for the optional calibration section of the HTML report.
// Precision, Recall and F1 are pre-formatted by the caller
// (for example "0.714") so this package never invents a
// rounding rule for figures it did not compute.
type Calibration struct {
	Label     string
	Precision string
	Recall    string
	F1        string
	TP        int
	FP        int
	FN        int
	TN        int
}

// HTML renders the triage report as a single self-contained
// HTML document: inline CSS only, no external resources and
// no scripts, so the file can be handed to a client as-is
// and opened offline. Every dynamic value is HTML-escaped.
//
// Accessibility/print (wave 7, 2026-12-10): semantic
// landmarks (header/main/footer, labelled sections,
// captioned tables with scoped headers), a skip link to
// the main landmark, a contrast-safe palette (body text
// #1a1d21 on #f6f7f9/#ffffff, loud marker #9c1c0e on
// white — both well above WCAG AA 4.5:1; loudness is
// also carried by the "[loud]" text, never colour
// alone), a visible focus outline, and print CSS
// (white background, black text, no page-break inside a
// signal article or table row, skip link hidden).
func HTML(found []signals.Signal, meta Meta) string {
	return HTMLWithCalibration(found, meta, nil)
}

// HTMLWithCalibration is HTML plus an optional calibration
// section. A nil or empty calibration slice omits the
// section entirely. Signals are rendered in the order
// given (callers pass them loud-first); the per-module
// summary table is sorted by module name so the output is
// deterministic for the same inputs. Every dynamic
// value is secret-scrubbed and bounded first (see
// scrub.go); summary counts cover the full input even
// when the rendered lists are capped.
func HTMLWithCalibration(found []signals.Signal, meta Meta, calibration []Calibration) string {
	clean := prepare(found)
	calRows, calTruncated := prepareCalibration(calibration)

	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	// Defence in depth for a file handed to a client: even
	// if a downstream tool injects markup, nothing loads,
	// runs, or submits anywhere.
	b.WriteString("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n")
	b.WriteString("<meta name=\"referrer\" content=\"no-referrer\">\n")
	b.WriteString("<title>B0LA-HUNT3R access-control triage report</title>\n<style>\n")
	b.WriteString(htmlCSS)
	b.WriteString("</style>\n</head>\n<body>\n")
	b.WriteString("<a class=\"skip-link\" href=\"#main\">Skip to report content</a>\n")

	b.WriteString("<header class=\"page-header\">\n<h1>B0LA-HUNT3R access-control triage report</h1>\n")
	b.WriteString("<p class=\"banner\"><strong>Signals are not findings.</strong> ")
	b.WriteString("Every item below is a deterministic shape observed in recorded traffic ")
	b.WriteString("that deserves verification; it becomes a finding only when the oracle ")
	b.WriteString("confirms it under the second-run reproduction rule. ")
	b.WriteString("Fixes are written for the confirmed case.</p>\n</header>\n<main id=\"main\" tabindex=\"-1\">\n")

	b.WriteString("<section aria-labelledby=\"summary-heading\">\n<h2 id=\"summary-heading\">Summary</h2>\n<ul class=\"counts\">\n")
	fmt.Fprintf(&b, "<li>Exchanges scanned: <strong>%d</strong></li>\n", clampCount(meta.ExchangesScanned))
	fmt.Fprintf(&b, "<li>Signals: <strong>%d</strong></li>\n", clean.total)
	fmt.Fprintf(&b, "<li>Loud signals: <strong>%d</strong></li>\n", clean.loud)
	if meta.SpecIncluded {
		b.WriteString("<li>Spec-side inventories included: shadow, bulk</li>\n")
	}
	b.WriteString("</ul>\n")

	if len(clean.modules) > 0 {
		b.WriteString("<table>\n<caption>Signals by module</caption>\n<thead><tr><th scope=\"col\">Module</th><th scope=\"col\">Signals</th></tr></thead>\n<tbody>\n")
		for _, m := range clean.modules {
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%d</td></tr>\n",
				html.EscapeString(m.name), m.count)
		}
		if clean.moreModules > 0 {
			fmt.Fprintf(&b, "<tr><td>… (%d more modules)</td><td>%d</td></tr>\n",
				clean.moreModules, clean.moreModuleSignals)
		}
		b.WriteString("</tbody>\n</table>\n")
	}
	b.WriteString("</section>\n")

	if clean.total == 0 {
		b.WriteString("<section aria-labelledby=\"signals-heading\">\n<h2 id=\"signals-heading\">Signals</h2>\n")
		b.WriteString("<p class=\"empty\">No signals: every inventory was quiet on these recordings. ")
		b.WriteString("That means no suspicious shape was visible in the recorded traffic — ")
		b.WriteString("not proof the target is safe.</p>\n</section>\n")
	} else {
		b.WriteString("<section aria-labelledby=\"signals-heading\">\n<h2 id=\"signals-heading\">Signals (loudest first)</h2>\n")
		for i, s := range clean.signals {
			class := "signal"
			marker := ""
			if s.loud {
				class = "signal loud"
				marker = " <span class=\"loud-marker\">[loud]</span>"
			}
			fmt.Fprintf(&b, "<article class=\"%s\" aria-labelledby=\"signal-%d-heading\">\n", class, i+1)
			fmt.Fprintf(&b, "<h3 id=\"signal-%d-heading\"><code>%s</code> — %s%s</h3>\n", i+1,
				html.EscapeString(s.subject),
				html.EscapeString(s.verdict),
				marker)
			b.WriteString("<dl>\n")
			fmt.Fprintf(&b, "<dt>Module</dt><dd><code>%s</code></dd>\n",
				html.EscapeString(s.module))
			fmt.Fprintf(&b, "<dt>Observed</dt><dd>%s</dd>\n",
				html.EscapeString(s.detail))
			fmt.Fprintf(&b, "<dt>Fix if confirmed</dt><dd>%s</dd>\n",
				html.EscapeString(s.remediation))
			b.WriteString("</dl>\n</article>\n")
		}
		if clean.truncatedSignals > 0 {
			fmt.Fprintf(&b, "<p class=\"truncated\">… and %d more %s not shown "+
				"(report truncated at %d signals; summary counts cover all %d).</p>\n",
				clean.truncatedSignals,
				plural(clean.truncatedSignals, "signal", "signals"),
				maxSignalsRendered, clean.total)
		}
		b.WriteString("</section>\n")
	}

	if len(calibration) > 0 {
		b.WriteString("<section aria-labelledby=\"calibration-heading\">\n<h2 id=\"calibration-heading\">Calibration</h2>\n")
		b.WriteString("<p>Calibration figures describe the labelled cases supplied with ")
		b.WriteString("this report; they are not a claim about unlabelled production traffic.</p>\n")
		b.WriteString("<table>\n<caption>Calibration scorecard</caption>\n<thead><tr><th scope=\"col\">Label</th><th scope=\"col\">Precision</th><th scope=\"col\">Recall</th>")
		b.WriteString("<th scope=\"col\">F1</th><th scope=\"col\">TP</th><th scope=\"col\">FP</th><th scope=\"col\">FN</th><th scope=\"col\">TN</th></tr></thead>\n<tbody>\n")
		for _, c := range calRows {
			fmt.Fprintf(&b,
				"<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr>\n",
				html.EscapeString(c.label),
				html.EscapeString(c.precision),
				html.EscapeString(c.recall),
				html.EscapeString(c.f1),
				c.tp, c.fp, c.fn, c.tn)
		}
		if calTruncated > 0 {
			fmt.Fprintf(&b, "<tr><td colspan=\"8\">… and %d more calibration %s not shown "+
				"(report truncated at %d rows).</td></tr>\n",
				calTruncated, plural(calTruncated, "row", "rows"),
				maxCalibrationRows)
		}
		b.WriteString("</tbody>\n</table>\n</section>\n")
	}

	b.WriteString("</main>\n<footer aria-labelledby=\"guardrails-heading\">\n<h2 id=\"guardrails-heading\">Guardrails</h2>\n<ul>\n")
	b.WriteString("<li>Authorised targets and owned test accounts only.</li>\n")
	b.WriteString("<li>Recorded traffic only; this report sent no requests.</li>\n")
	b.WriteString("<li>Secret values are never printed; credentials are compared by hash.</li>\n")
	b.WriteString("<li>Destructive and non-idempotent writes are excluded from any replay set.</li>\n")
	b.WriteString("</ul>\n</footer>\n")

	b.WriteString("</body>\n</html>\n")
	return b.String()
}

// htmlCSS is the report's only styling: inline, system fonts,
// no external fonts, images or imports of any kind.
const htmlCSS = `body{margin:0;background:#f6f7f9;color:#1a1d21;
font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
line-height:1.5}
.skip-link{position:absolute;left:-9999px;top:0;background:#ffffff;color:#0b5394;
padding:10px 16px;border:2px solid #0b5394;border-radius:0 0 6px 0;font-weight:700}
.skip-link:focus{left:0}
a:focus-visible{outline:3px solid #0b5394;outline-offset:2px}
.page-header,main,footer{max-width:880px;margin:0 auto;padding-left:20px;padding-right:20px}
.page-header{padding-top:32px}
main{padding-bottom:8px}
footer{padding-bottom:48px}
h1{font-size:26px;margin:0 0 16px}
h2{font-size:19px;margin:32px 0 12px;border-bottom:2px solid #8a94a0;padding-bottom:6px}
h3{font-size:16px;margin:0 0 8px;word-break:break-word}
.banner{background:#fff4d6;color:#1a1d21;border:1px solid #8a6d00;border-left:6px solid #8a6d00;
border-radius:6px;padding:14px 16px;margin:0}
.counts{list-style:none;display:flex;flex-wrap:wrap;gap:12px;padding:0;margin:0 0 16px}
.counts li{background:#ffffff;border:1px solid #8a94a0;border-radius:6px;padding:10px 14px}
table{border-collapse:collapse;background:#ffffff;min-width:280px}
caption{text-align:left;font-weight:700;padding:0 0 8px}
th,td{border:1px solid #8a94a0;padding:7px 12px;text-align:left}
th{background:#eceff3;color:#1a1d21}
.signal{background:#ffffff;border:1px solid #8a94a0;border-left:6px solid #5b6672;
border-radius:6px;padding:16px;margin:0 0 14px}
.signal.loud{border-left-color:#9c1c0e}
.loud-marker{color:#9c1c0e;font-weight:700}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
background:#eceff3;color:#1a1d21;border-radius:4px;padding:1px 5px}
dl{margin:0}
dt{font-weight:700;margin-top:10px}
dd{margin:2px 0 0}
.empty{background:#ffffff;border:1px solid #8a94a0;border-radius:6px;padding:16px}
@media print{
@page{margin:18mm}
body{background:#ffffff;color:#000000;font-size:11pt}
.skip-link{display:none}
.page-header,main,footer{max-width:none;padding-left:0;padding-right:0}
.page-header{padding-top:0}
footer{padding-bottom:0}
.banner,.counts li,table,.signal,.empty{background:#ffffff;color:#000000}
.signal,table,tr{break-inside:avoid;page-break-inside:avoid}
h2,h3{break-after:avoid;page-break-after:avoid}
a{color:#000000;text-decoration:none}
}
@media (prefers-color-scheme: dark){
body{background:#111418;color:#e6e9ee}
a{color:#8ab4ff}
.skip-link{background:#1a1e24;color:#8ab4ff;border-color:#8ab4ff}
.banner{background:#3a2f10;color:#f5e6b8;border-color:#c9a227;border-left-color:#c9a227}
.counts li,table,.signal,.empty{background:#1a1e24;color:#e6e9ee;border-color:#5b6672}
th{background:#262c34;color:#e6e9ee}
th,td{border-color:#5b6672}
.signal{border-left-color:#8a94a0}
.signal.loud{border-left-color:#ff8a75}
.loud-marker{color:#ff8a75}
code{background:#262c34;color:#e6e9ee}
h2{border-bottom-color:#5b6672}
}
`
