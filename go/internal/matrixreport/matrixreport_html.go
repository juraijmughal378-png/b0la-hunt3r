package matrixreport

import (
	"fmt"
	"html"
	"strings"
)

// HTML renders the same client-grade summary as Markdown
// as a single standalone HTML document: title, scope,
// outcome counts, the full table of checks, a findings
// section (with fix guidance) for reportable rows only,
// and cleanup warnings for any row whose cleanup was
// not verified.
//
// The document is self-contained — all styling is inline
// in one <style> block, with no external assets and no
// scripts — so it can be handed to a client as a single
// file. Every dynamic value (identities and every row
// field) is HTML-escaped before interpolation, so
// untrusted row text such as a check name or detail
// containing markup can never inject elements into the
// report. Pure and offline, like Markdown: deterministic
// output for the same inputs, inputs never mutated.
func HTML(rows []Row, owner, accessedAs string) string {
	c := countRows(rows)
	var b strings.Builder

	b.WriteString("<!DOCTYPE html>\n")
	b.WriteString("<html lang=\"en\">\n")
	b.WriteString("<head>\n")
	b.WriteString("<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	b.WriteString("<title>B0LA-HUNT3R authorization matrix report</title>\n")
	b.WriteString("<style>\n")
	b.WriteString(htmlCSS)
	b.WriteString("</style>\n")
	b.WriteString("</head>\n")
	b.WriteString("<body>\n")
	b.WriteString("<a class=\"skip-link\" href=\"#main\">Skip to main content</a>\n")

	b.WriteString("<header>\n")
	b.WriteString("<h1>B0LA-HUNT3R authorization matrix report</h1>\n")
	b.WriteString("<p>Verification-first: a check is a <strong>finding</strong> only " +
		"when it is reportable — confirmed under the second-run reproduction " +
		"rule. Candidates and inconclusive checks are listed for triage and " +
		"are not confirmed issues.</p>\n")
	fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(authenticityNote))
	b.WriteString("</header>\n")

	b.WriteString("<main id=\"main\">\n")

	b.WriteString("<section aria-labelledby=\"scope-heading\">\n")
	b.WriteString("<h2 id=\"scope-heading\">Scope</h2>\n")
	b.WriteString("<ul>\n")
	fmt.Fprintf(&b, "<li>Owner identity: %s</li>\n", escIdentity(owner))
	fmt.Fprintf(&b, "<li>Accessed as: %s</li>\n", escIdentity(accessedAs))
	fmt.Fprintf(&b, "<li>Checks run: %d</li>\n", len(rows))
	if sameIdentity(owner, accessedAs) {
		b.WriteString("<li>⚠ Owner and accessed-as are the same identity: " +
			"access by the owner is expected and is not cross-identity " +
			"proof, so same-identity rows are never findings.</li>\n")
	}
	b.WriteString("</ul>\n")
	b.WriteString("</section>\n")

	b.WriteString("<section aria-labelledby=\"summary-heading\">\n")
	b.WriteString("<h2 id=\"summary-heading\">Summary</h2>\n")
	b.WriteString("<ul>\n")
	fmt.Fprintf(&b, "<li>Reportable findings: %d</li>\n", c.reportable)
	fmt.Fprintf(&b, "<li>Candidates (not reportable): %d</li>\n", c.candidates)
	fmt.Fprintf(&b, "<li>Inconclusive: %d</li>\n", c.inconclusive)
	fmt.Fprintf(&b, "<li>Not confirmed: %d</li>\n", c.notConfirmed)
	fmt.Fprintf(&b, "<li>Other (indeterminate/unclassified): %d</li>\n", c.other)
	fmt.Fprintf(&b, "<li>Total checks: %d</li>\n", len(rows))
	b.WriteString("</ul>\n")
	b.WriteString("</section>\n")

	b.WriteString("<section aria-labelledby=\"checks-heading\">\n")
	b.WriteString("<h2 id=\"checks-heading\">Checks</h2>\n")
	if len(rows) == 0 {
		b.WriteString("<p>No checks were recorded.</p>\n")
	} else {
		b.WriteString("<div class=\"table-wrap\" role=\"region\" " +
			"aria-label=\"Authorization matrix checks\" tabindex=\"0\">\n")
		b.WriteString("<table>\n")
		b.WriteString("<caption>Authorization matrix checks</caption>\n")
		b.WriteString("<thead>\n<tr>" +
			"<th scope=\"col\">Check</th>" +
			"<th scope=\"col\">Method</th>" +
			"<th scope=\"col\">Verdict</th>" +
			"<th scope=\"col\">Class</th>" +
			"<th scope=\"col\">Rule</th>" +
			"<th scope=\"col\">Reportable</th>" +
			"<th scope=\"col\">Candidate</th>" +
			"<th scope=\"col\">Cleanup verified</th>" +
			"<th scope=\"col\">Duration (ms)</th>" +
			"<th scope=\"col\">Detail</th>" +
			"</tr>\n</thead>\n")
		b.WriteString("<tbody>\n")
		for _, row := range rows {
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"+
				"<td>%t</td><td>%t</td><td>%t</td><td class=\"num\">%d</td><td>%s</td></tr>\n",
				html.EscapeString(scrubText(row.Name)),
				html.EscapeString(scrubText(row.Method)),
				html.EscapeString(scrubText(row.Verdict)),
				html.EscapeString(scrubText(classLabel(row))),
				html.EscapeString(scrubText(ruleOrDash(row.Rule))),
				effectiveReportable(row), effectiveCandidate(row),
				row.CleanupVerified,
				durationOrZero(row.DurationMillis),
				html.EscapeString(scrubText(row.Detail)))
		}
		b.WriteString("</tbody>\n</table>\n</div>\n")
	}
	b.WriteString("</section>\n")

	b.WriteString("<section aria-labelledby=\"findings-heading\">\n")
	b.WriteString("<h2 id=\"findings-heading\">Findings</h2>\n")
	findings := 0
	for _, row := range rows {
		if !effectiveReportable(row) {
			continue
		}
		findings++
		b.WriteString("<article>\n")
		fmt.Fprintf(&b, "<h3>%s — %s</h3>\n",
			html.EscapeString(scrubText(row.Name)), html.EscapeString(scrubText(row.Method)))
		b.WriteString("<ul>\n")
		fmt.Fprintf(&b, "<li>Verdict: %s</li>\n", html.EscapeString(scrubText(row.Verdict)))
		fmt.Fprintf(&b, "<li>Class: %s</li>\n",
			html.EscapeString(scrubText(classLabel(row))))
		if strings.TrimSpace(row.Rule) != "" {
			fmt.Fprintf(&b, "<li>Rule: %s</li>\n",
				html.EscapeString(scrubText(row.Rule)))
		}
		if strings.TrimSpace(row.Detail) != "" {
			fmt.Fprintf(&b, "<li>Evidence: %s</li>\n",
				html.EscapeString(scrubText(row.Detail)))
		}
		if !row.CleanupVerified {
			b.WriteString("<li>⚠ Cleanup unverified for this finding: the " +
				"test object may not have been restored to its original " +
				"state (see Cleanup below).</li>\n")
		}
		b.WriteString("</ul>\n")
		b.WriteString("<h4>Fix</h4>\n")
		b.WriteString("<ul>\n")
		b.WriteString("<li>Enforce ownership in the data layer with a scoped " +
			"lookup — query by object ID <strong>and</strong> the authenticated " +
			"owner/tenant (e.g. <code>WHERE id = ? AND owner_id = ?</code>) — " +
			"rather than fetching the object first and checking ownership " +
			"afterwards in one handler. Apply it to every method (read, write " +
			"and delete), not only the handler that was reported.</li>\n")
		b.WriteString("<li>Return <strong>404</strong> for another user's object, " +
			"identical to a nonexistent object, so the response cannot be used " +
			"as an existence oracle.</li>\n")
		b.WriteString("<li>Add a two-user regression test: the owner creates " +
			"the object, a second user attempts each method against it and is " +
			"refused (404), and the owner still succeeds. Run it in CI so the " +
			"fix cannot silently regress.</li>\n")
		b.WriteString("</ul>\n")
		b.WriteString("</article>\n")
	}
	if findings == 0 {
		b.WriteString("<p>No reportable findings. Candidates and inconclusive " +
			"checks, if any, still need a clean confirming run before they can " +
			"be reported as issues.</p>\n")
	}
	b.WriteString("</section>\n")

	b.WriteString("<section aria-labelledby=\"cleanup-heading\">\n")
	b.WriteString("<h2 id=\"cleanup-heading\">Cleanup</h2>\n")
	warnings := 0
	for _, row := range rows {
		if row.CleanupVerified {
			continue
		}
		if warnings == 0 {
			b.WriteString("<ul class=\"warnings\">\n")
		}
		warnings++
		fmt.Fprintf(&b, "<li>⚠ Cleanup not verified for <strong>%s</strong> (%s): "+
			"the test object may not have been restored to its original state. "+
			"Verify or restore it manually before retesting or handing the "+
			"target back.",
			html.EscapeString(scrubText(row.Name)), html.EscapeString(scrubText(row.Method)))
		if strings.TrimSpace(row.Detail) != "" {
			fmt.Fprintf(&b, " Detail: %s", html.EscapeString(scrubText(row.Detail)))
		}
		b.WriteString("</li>\n")
	}
	switch {
	case warnings > 0:
		b.WriteString("</ul>\n")
	case len(rows) == 0:
		b.WriteString("<p>No checks were recorded, so there is no cleanup to verify.</p>\n")
	default:
		b.WriteString("<p>Cleanup verified for every check.</p>\n")
	}
	b.WriteString("</section>\n")

	b.WriteString("</main>\n")
	b.WriteString("<footer>\n")
	b.WriteString("<p>Generated by B0LA-HUNT3R. Only reportable checks are " +
		"findings; candidates and inconclusive checks need a clean confirming " +
		"run before they can be reported as issues.</p>\n")
	b.WriteString("</footer>\n")
	b.WriteString("</body>\n")
	b.WriteString("</html>\n")

	return b.String()
}

// escIdentity mirrors identityOrUnspecified for HTML: a
// blank identity is shown as "(not specified)", and any
// other identity is HTML-escaped verbatim (no Markdown
// pipe escaping, which would show literally here).
func escIdentity(identity string) string {
	if strings.TrimSpace(identity) == "" {
		return "(not specified)"
	}
	return html.EscapeString(scrubText(identity))
}

// htmlCSS is the report's only styling: inline, with a
// light default, a dark variant following the reader's
// prefers-color-scheme, and print rules that force a
// legible black-on-white page.
const htmlCSS = `:root {
  color-scheme: light dark;
  --bg: #ffffff;
  --fg: #1a1a1a;
  --muted: #555555;
  --border: #cccccc;
  --surface: #f5f5f5;
  --accent: #0b5394;
  --warning-bg: #fff4e0;
  --warning-border: #b26a00;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #121212;
    --fg: #e8e8e8;
    --muted: #a8a8a8;
    --border: #3a3a3a;
    --surface: #1e1e1e;
    --accent: #7ab8f5;
    --warning-bg: #2e2110;
    --warning-border: #d99a3d;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0 auto;
  max-width: 64rem;
  padding: 1.5rem 1rem 3rem;
  background: var(--bg);
  color: var(--fg);
  font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
  line-height: 1.5;
}
.skip-link {
  position: absolute;
  left: -9999px;
  top: 0;
  padding: 0.5rem 1rem;
  background: var(--accent);
  color: var(--bg);
}
.skip-link:focus { left: 0; }
a { color: var(--accent); }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
header p, footer p { color: var(--muted); }
section { margin-top: 2rem; }
article {
  border: 1px solid var(--border);
  border-radius: 0.5rem;
  padding: 0.5rem 1rem 1rem;
  margin-top: 1rem;
}
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  background: var(--surface);
  padding: 0.1em 0.3em;
  border-radius: 0.25rem;
}
.table-wrap { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
caption { text-align: left; font-weight: 600; padding-bottom: 0.5rem; }
th, td {
  border: 1px solid var(--border);
  padding: 0.4rem 0.6rem;
  text-align: left;
  vertical-align: top;
}
thead th { background: var(--surface); }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
.warnings li {
  background: var(--warning-bg);
  border-left: 4px solid var(--warning-border);
  padding: 0.5rem 0.75rem;
  margin-top: 0.5rem;
  list-style: none;
}
.warnings { padding-left: 0; }
@media print {
  :root {
    --bg: #ffffff;
    --fg: #000000;
    --muted: #333333;
    --border: #999999;
    --surface: #ffffff;
    --accent: #000000;
    --warning-bg: #ffffff;
    --warning-border: #000000;
  }
  body { max-width: none; padding: 0; }
  .skip-link { display: none; }
  .table-wrap { overflow-x: visible; }
  table { font-size: 0.8rem; }
  article, tr { break-inside: avoid; }
  section { break-inside: auto; }
  a { color: inherit; text-decoration: none; }
}
`
