package report

import (
	"fmt"
	"html"
	"sort"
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
func HTML(found []signals.Signal, meta Meta) string {
	return HTMLWithCalibration(found, meta, nil)
}

// HTMLWithCalibration is HTML plus an optional calibration
// section. A nil or empty calibration slice omits the
// section entirely. Signals are rendered in the order
// given (callers pass them loud-first); the per-module
// summary table is sorted by module name so the output is
// deterministic for the same inputs.
func HTMLWithCalibration(found []signals.Signal, meta Meta, calibration []Calibration) string {
	loud := 0
	byModule := map[string]int{}
	for _, s := range found {
		if s.Loud {
			loud++
		}
		byModule[s.Module]++
	}
	modules := make([]string, 0, len(byModule))
	for m := range byModule {
		modules = append(modules, m)
	}
	sort.Strings(modules)

	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	b.WriteString("<title>B0LA-HUNT3R access-control triage report</title>\n<style>\n")
	b.WriteString(htmlCSS)
	b.WriteString("</style>\n</head>\n<body>\n<main>\n")

	b.WriteString("<header>\n<h1>B0LA-HUNT3R access-control triage report</h1>\n")
	b.WriteString("<p class=\"banner\"><strong>Signals are not findings.</strong> ")
	b.WriteString("Every item below is a deterministic shape observed in recorded traffic ")
	b.WriteString("that deserves verification; it becomes a finding only when the oracle ")
	b.WriteString("confirms it under the second-run reproduction rule. ")
	b.WriteString("Fixes are written for the confirmed case.</p>\n</header>\n")

	b.WriteString("<section>\n<h2>Summary</h2>\n<ul class=\"counts\">\n")
	fmt.Fprintf(&b, "<li>Exchanges scanned: <strong>%d</strong></li>\n", meta.ExchangesScanned)
	fmt.Fprintf(&b, "<li>Signals: <strong>%d</strong></li>\n", len(found))
	fmt.Fprintf(&b, "<li>Loud signals: <strong>%d</strong></li>\n", loud)
	if meta.SpecIncluded {
		b.WriteString("<li>Spec-side inventories included: shadow, bulk</li>\n")
	}
	b.WriteString("</ul>\n")

	if len(modules) > 0 {
		b.WriteString("<table>\n<thead><tr><th>Module</th><th>Signals</th></tr></thead>\n<tbody>\n")
		for _, m := range modules {
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%d</td></tr>\n",
				html.EscapeString(m), byModule[m])
		}
		b.WriteString("</tbody>\n</table>\n")
	}
	b.WriteString("</section>\n")

	if len(found) == 0 {
		b.WriteString("<section>\n<h2>Signals</h2>\n")
		b.WriteString("<p class=\"empty\">No signals: every inventory was quiet on these recordings. ")
		b.WriteString("That means no suspicious shape was visible in the recorded traffic — ")
		b.WriteString("not proof the target is safe.</p>\n</section>\n")
	} else {
		b.WriteString("<section>\n<h2>Signals (loudest first)</h2>\n")
		for _, s := range found {
			class := "signal"
			marker := ""
			if s.Loud {
				class = "signal loud"
				marker = " <span class=\"loud-marker\">[loud]</span>"
			}
			fmt.Fprintf(&b, "<article class=\"%s\">\n", class)
			fmt.Fprintf(&b, "<h3><code>%s</code> — %s%s</h3>\n",
				html.EscapeString(s.Subject),
				html.EscapeString(s.Verdict),
				marker)
			b.WriteString("<dl>\n")
			fmt.Fprintf(&b, "<dt>Module</dt><dd><code>%s</code></dd>\n",
				html.EscapeString(s.Module))
			fmt.Fprintf(&b, "<dt>Observed</dt><dd>%s</dd>\n",
				html.EscapeString(s.Detail))
			fmt.Fprintf(&b, "<dt>Fix if confirmed</dt><dd>%s</dd>\n",
				html.EscapeString(signals.Remediation(s.Module, s.Verdict)))
			b.WriteString("</dl>\n</article>\n")
		}
		b.WriteString("</section>\n")
	}

	if len(calibration) > 0 {
		b.WriteString("<section>\n<h2>Calibration</h2>\n")
		b.WriteString("<p>Calibration figures describe the labelled cases supplied with ")
		b.WriteString("this report; they are not a claim about unlabelled production traffic.</p>\n")
		b.WriteString("<table>\n<thead><tr><th>Label</th><th>Precision</th><th>Recall</th>")
		b.WriteString("<th>F1</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th></tr></thead>\n<tbody>\n")
		for _, c := range calibration {
			fmt.Fprintf(&b,
				"<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr>\n",
				html.EscapeString(c.Label),
				html.EscapeString(c.Precision),
				html.EscapeString(c.Recall),
				html.EscapeString(c.F1),
				c.TP, c.FP, c.FN, c.TN)
		}
		b.WriteString("</tbody>\n</table>\n</section>\n")
	}

	b.WriteString("<section>\n<h2>Guardrails</h2>\n<ul>\n")
	b.WriteString("<li>Authorised targets and owned test accounts only.</li>\n")
	b.WriteString("<li>Recorded traffic only; this report sent no requests.</li>\n")
	b.WriteString("<li>Secret values are never printed; credentials are compared by hash.</li>\n")
	b.WriteString("<li>Destructive and non-idempotent writes are excluded from any replay set.</li>\n")
	b.WriteString("</ul>\n</section>\n")

	b.WriteString("</main>\n</body>\n</html>\n")
	return b.String()
}

// htmlCSS is the report's only styling: inline, system fonts,
// no external fonts, images or imports of any kind.
const htmlCSS = `body{margin:0;background:#f6f7f9;color:#1a1d21;
font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
line-height:1.5}
main{max-width:880px;margin:0 auto;padding:32px 20px 48px}
h1{font-size:26px;margin:0 0 16px}
h2{font-size:19px;margin:32px 0 12px;border-bottom:2px solid #d8dde3;padding-bottom:6px}
h3{font-size:16px;margin:0 0 8px;word-break:break-word}
.banner{background:#fff4d6;border:1px solid #e3c565;border-left:6px solid #d9a400;
border-radius:6px;padding:14px 16px;margin:0}
.counts{list-style:none;display:flex;flex-wrap:wrap;gap:12px;padding:0;margin:0 0 16px}
.counts li{background:#ffffff;border:1px solid #d8dde3;border-radius:6px;padding:10px 14px}
table{border-collapse:collapse;background:#ffffff;min-width:280px}
th,td{border:1px solid #d8dde3;padding:7px 12px;text-align:left}
th{background:#eceff3}
.signal{background:#ffffff;border:1px solid #d8dde3;border-left:6px solid #9aa5b1;
border-radius:6px;padding:16px;margin:0 0 14px}
.signal.loud{border-left-color:#c0392b}
.loud-marker{color:#c0392b;font-weight:700}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
background:#eceff3;border-radius:4px;padding:1px 5px}
dl{margin:0}
dt{font-weight:700;margin-top:10px}
dd{margin:2px 0 0}
.empty{background:#ffffff;border:1px solid #d8dde3;border-radius:6px;padding:16px}
`
