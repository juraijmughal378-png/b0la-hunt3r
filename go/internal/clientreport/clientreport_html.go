package clientreport

import (
	"fmt"
	"html"
	"strings"
)

// HTML renders the same report as Markdown as one
// standalone document: inline CSS only, no external
// assets, no scripts — handable to a client as a single
// file. Every dynamic value is scrubbed, then
// HTML-escaped, so untrusted pack/matrix text can never
// inject markup (or a raw secret) into the deliverable.
func HTML(r Report) string {
	r = r.renderable()
	var b strings.Builder
	title := esc(r.Title)
	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n")
	b.WriteString("<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	fmt.Fprintf(&b, "<title>%s</title>\n<style>\n%s</style>\n</head>\n<body>\n", title, htmlCSS)
	b.WriteString("<a class=\"skip-link\" href=\"#main\">Skip to main content</a>\n")
	fmt.Fprintf(&b, "<header>\n<h1>%s</h1>\n<ul>\n", title)
	if r.Client != "" {
		fmt.Fprintf(&b, "<li>Client: %s</li>\n", esc(r.Client))
	}
	if r.Date != "" {
		fmt.Fprintf(&b, "<li>Date: %s</li>\n", esc(r.Date))
	}
	b.WriteString("<li>Tool: B0LA-HUNT3R (verification-first access-control testing)</li>\n")
	b.WriteString("<li>Proof standard: confirmed findings only — see Methodology</li>\n</ul>\n</header>\n")
	b.WriteString("<main id=\"main\" tabindex=\"-1\">\n")

	b.WriteString("<section aria-labelledby=\"summary-heading\">\n<h2 id=\"summary-heading\">Executive summary</h2>\n")
	if len(r.Findings) == 0 {
		b.WriteString("<p>No confirmed findings. Nothing in the supplied evidence met the " +
			"confirmation bar (deterministic proof, controls clean, second clean run); " +
			"candidates and inconclusive checks, if any, are listed for triage below " +
			"and are not confirmed issues.</p>\n")
	} else {
		fmt.Fprintf(&b, "<p><strong>%d confirmed finding(s).</strong> Every finding below was "+
			"proven with a planted canary / private-value proof under a second identity, "+
			"with unauthenticated and reflection controls clean, and reproduced on a "+
			"second clean run. Status, size or timing similarity never confirms a finding.</p>\n",
			len(r.Findings))
	}
	b.WriteString("<table>\n<caption>Confirmed findings by severity</caption>\n<thead><tr>" +
		"<th scope=\"col\">Severity</th><th scope=\"col\">Confirmed</th></tr></thead>\n<tbody>\n")
	for _, sev := range severityOrder {
		fmt.Fprintf(&b, "<tr><th scope=\"row\">%s</th><td class=\"num\">%d</td></tr>\n", sev, r.severityCounts()[sev])
	}
	if n := r.unrecognisedSeverityCount(); n > 0 {
		fmt.Fprintf(&b, "<tr><th scope=\"row\">unrecognised</th><td class=\"num\">%d</td></tr>\n", n)
	}
	b.WriteString("</tbody>\n</table>\n")
	b.WriteString("<table>\n<caption>Confirmed findings by class (derived from pack)</caption>\n" +
		"<thead><tr><th scope=\"col\">Class</th><th scope=\"col\">Confirmed</th></tr></thead>\n<tbody>\n")
	classCounts := r.classCounts()
	if len(classCounts) == 0 {
		b.WriteString("<tr><th scope=\"row\">-</th><td class=\"num\">0</td></tr>\n")
	}
	for _, class := range sortedClassKeys(classCounts) {
		fmt.Fprintf(&b, "<tr><th scope=\"row\">%s</th><td class=\"num\">%d</td></tr>\n", esc(classDisplay(class)), classCounts[class])
	}
	b.WriteString("</tbody>\n</table>\n")
	if len(r.Matrix) > 0 {
		rep, cand, inc, notConf, other := r.matrixCounts()
		fmt.Fprintf(&b, "<p>Authorization matrix: %d check(s) run — %d reportable, %d candidate(s), "+
			"%d inconclusive, %d not confirmed%s. Matrix rows are coverage/triage evidence and "+
			"are not added to the confirmed count above (a row and a pack may describe the "+
			"same issue).</p>\n", len(r.Matrix), rep, cand, inc, notConf, matrixOtherSuffix(other))
		if rep > len(r.Findings) {
			fmt.Fprintf(&b, "<p class=\"warning\"><strong>Gap flagged:</strong> %d reportable matrix "+
				"row(s) but %d confirmed pack(s) supplied — reportable rows without an evidence "+
				"pack are not counted as findings here. Supply their packs or treat them as "+
				"unproven.</p>\n", rep, len(r.Findings))
		}
	}
	if r.Duplicates > 0 {
		fmt.Fprintf(&b, "<p>%d duplicate evidence pack(s) were supplied and counted once.</p>\n", r.Duplicates)
	}
	if len(r.Excluded) > 0 {
		fmt.Fprintf(&b, "<p>%d non-confirmed pack(s) were supplied and excluded from findings "+
			"(listed under Triage).</p>\n", len(r.Excluded))
	}
	for _, line := range r.executiveLines() {
		fmt.Fprintf(&b, "<p>%s</p>\n", esc(line))
	}
	b.WriteString("</section>\n")

	b.WriteString("<section aria-labelledby=\"findings-heading\">\n<h2 id=\"findings-heading\">Findings</h2>\n")
	if len(r.Findings) == 0 {
		b.WriteString("<p>None confirmed.</p>\n")
	}
	for i, f := range r.Findings {
		p := f.Pack
		fmt.Fprintf(&b, "<article aria-labelledby=\"finding-f%d-heading\">\n", i+1)
		fmt.Fprintf(&b, "<h3 id=\"finding-f%d-heading\">F%d. %s</h3>\n<ul>\n", i+1, i+1, esc(p.Finding.Title))
		fmt.Fprintf(&b, "<li>Severity: %s</li>\n", esc(severityLabel(f)))
		fmt.Fprintf(&b, "<li>OWASP: %s</li>\n<li>CWE: %s</li>\n", esc(dash(p.Finding.OWASP)), esc(dash(p.Finding.CWE)))
		fmt.Fprintf(&b, "<li>Class: %s (derived from pack title/OWASP mapping)</li>\n", esc(classDisplay(classOf(f))))
		fmt.Fprintf(&b, "<li>Owner identity: %s</li>\n<li>Accessed as: %s</li>\n</ul>\n",
			esc(p.Identities.Owner), esc(p.Identities.AccessedAs))
		b.WriteString("<h4>Proof summary (hash-only)</h4>\n<ul>\n")
		fmt.Fprintf(&b, "<li>Oracle verdict: %s (rule: %s)</li>\n", esc(p.Oracle.Verdict), esc(p.Oracle.Rule))
		if strings.TrimSpace(p.Oracle.Detail) != "" {
			fmt.Fprintf(&b, "<li>Oracle detail: %s</li>\n", esc(p.Oracle.Detail))
		}
		fmt.Fprintf(&b, "<li>Proof value SHA-256: <code>%s</code> (raw marker/private value "+
			"never stored or printed)</li>\n", html.EscapeString(safeHash(p.Canary.MarkerSHA256)))
		fmt.Fprintf(&b, "<li>Reproductions: %d (second clean run confirmed: %s)</li>\n",
			p.Reproduction.Runs, yesNo(p.Reproduction.SecondRunConfirmed))
		fmt.Fprintf(&b, "<li>%s</li>\n", esc(packTimingLabel(p)))
		fmt.Fprintf(&b, "<li>%s</li>\n", esc(integrityLabel(f.Integrity)))
		if line := cleanupLine(f); line != "" {
			fmt.Fprintf(&b, "<li>%s</li>\n", esc(line))
		}
		b.WriteString("</ul>\n")
		fmt.Fprintf(&b, "<h4>Comparison matrix</h4>\n<div class=\"table-wrap\" role=\"region\" "+
			"aria-label=\"Comparison matrix for finding F%d\" tabindex=\"0\">\n"+
			"<table>\n<caption>Comparison matrix for finding F%d</caption>\n", i+1, i+1)
		b.WriteString(
			"<thead><tr><th scope=\"col\">Leg</th><th scope=\"col\">Identity</th>" +
				"<th scope=\"col\">Request</th><th scope=\"col\">Status</th>" +
				"<th scope=\"col\">Response SHA-256</th></tr></thead>\n<tbody>\n")
		for _, ex := range p.Exchanges {
			fmt.Fprintf(&b, "<tr><th scope=\"row\">%s</th><td>%s</td><td>%s %s</td><td class=\"num\">%d</td>"+
				"<td><code>%s</code></td></tr>\n",
				esc(ex.Role), esc(ex.Identity), esc(strings.ToUpper(ex.Method)),
				esc(safeURL(ex.URL)), ex.Status, html.EscapeString(safeHash(ex.ResponseSHA256)))
		}
		b.WriteString("</tbody>\n</table>\n</div>\n")
		b.WriteString("<p>Request/response hashes bind this report to the redacted captures in " +
			"the evidence pack; auth values and raw proof values are never in either artefact.</p>\n")
		b.WriteString("<h4>Remediation</h4>\n")
		switch remediationState(p) {
		case "missing":
			b.WriteString("<p>No finding-specific remediation was supplied in the " +
				"evidence pack.</p>\n")
		case "generic":
			fmt.Fprintf(&b, "<p>%s</p>\n", esc(p.Remediation))
			b.WriteString("<p class=\"warning\">⚠ The pack remediation above is generic — it does not " +
				"name the authorisation check to change. Follow the standard " +
				"pattern below:</p>\n")
		default:
			fmt.Fprintf(&b, "<p>%s</p>\n", esc(p.Remediation))
		}
		b.WriteString("<h4>Recommended fix (standard pattern)</h4>\n")
		if remediationState(p) == "specific" {
			b.WriteString("<p>The pack remediation above is finding-specific and governs if " +
				"it ever conflicts with this standard pattern for the class:</p>\n<ul>\n")
		} else {
			b.WriteString("<p>The standard pattern for the class is the actionable " +
				"guidance for this finding:</p>\n<ul>\n")
		}
		for _, rec := range fixRecommendations(classOf(f)) {
			fmt.Fprintf(&b, "<li>%s</li>\n", esc(rec))
		}
		b.WriteString("</ul>\n")
		b.WriteString("<h4>Retest instructions</h4>\n<ol>\n")
		for _, step := range retestInstructions(f) {
			// Steps are report-authored; identity labels inside
			// were Markdown-escaped, so undo those escapes
			// before HTML-escaping to avoid showing them
			// literally or double-escaping angle brackets.
			fmt.Fprintf(&b, "<li>%s</li>\n", html.EscapeString(mdUnescape(step)))
		}
		b.WriteString("</ol>\n</article>\n")
	}
	b.WriteString("</section>\n")

	if len(r.Findings) > 0 {
		b.WriteString("<section aria-labelledby=\"fixes-heading\">\n" +
			"<h2 id=\"fixes-heading\">Fix recommendations (priority order)</h2>\n" +
			"<p>Fix in finding order (severity first). Each row's first action " +
			"is the class-specific standard pattern; the full pattern and the " +
			"finding-specific pack remediation are under each finding.</p>\n" +
			"<div class=\"table-wrap\" role=\"region\" aria-label=\"Fix recommendations\" tabindex=\"0\">\n" +
			"<table>\n<caption>Fix recommendations in priority order</caption>\n<thead><tr>" +
			"<th scope=\"col\">Priority</th><th scope=\"col\">Severity</th>" +
			"<th scope=\"col\">Class</th><th scope=\"col\">First action</th></tr></thead>\n<tbody>\n")
		for _, i := range r.priorityIndices() {
			f := r.Findings[i]
			fmt.Fprintf(&b, "<tr><th scope=\"row\">F%d</th><td>%s</td><td>%s</td><td>%s</td></tr>\n",
				i+1, esc(severityLabel(f)), esc(classDisplay(classOf(f))),
				esc(firstFixAction(f)))
		}
		b.WriteString("</tbody>\n</table>\n</div>\n" +
			"<p>Closure rule: a finding closes only after its retest instructions " +
			"pass twice under clean controls — a code change alone, a single pass, " +
			"or an ML score never closes it.</p>\n</section>\n")
	}

	if r.IncludeTaxonomy {
		b.WriteString(RenderTaxonomySectionHTML(r.taxonomyInputs()))
	}

	b.WriteString("<section aria-labelledby=\"methodology-heading\">\n" +
		"<h2 id=\"methodology-heading\">Methodology</h2>\n" +
		"<p>Verification-first: signals are cheap, findings need proof.</p>\n<ul>\n" +
		"<li>Two (or more) provisioned test identities: an owner/victim identity plants a " +
		"canary object carrying an unguessable marker; a second identity replays the " +
		"owner's request with its own credentials (auth swap).</li>\n" +
		"<li>Deterministic oracle: CONFIRMED only when the owner's canary marker or an " +
		"owner-only private value (or, for write/function findings, the verified state " +
		"effect) is observed under the second identity. HTTP status, body size, " +
		"similarity or timing never confirm.</li>\n" +
		"<li>Controls: an unauthenticated replay rules out public access, a reflection " +
		"(junk-parameter) control rules out echo, and a fresh-conditions replay " +
		"separates cache leaks from missing authorization. A dirty control downgrades " +
		"the verdict to INCONCLUSIVE.</li>\n" +
		"<li>Second clean run: every reportable finding reproduced on an independent " +
		"second run. Confirmed-once results are candidates, not findings.</li>\n" +
		"<li>Evidence: each finding ships a proof-contract evidence pack (hashes, " +
		"comparison matrix, redacted traces, curl replay script with credential " +
		"placeholder) that a reviewer can verify offline.</li>\n</ul>\n</section>\n")

	b.WriteString("<section aria-labelledby=\"scope-heading\">\n" +
		"<h2 id=\"scope-heading\">Scope and guardrails</h2>\n<ul>\n")
	fmt.Fprintf(&b, "<li>Owner identity: %s</li>\n<li>Accessed as: %s</li>\n",
		esc(dash(r.Owner)), esc(dash(r.AccessedAs)))
	fmt.Fprintf(&b, "<li>In-scope hosts (from packs): %s</li>\n", esc(dash(strings.Join(r.Hosts, ", "))))
	fmt.Fprintf(&b, "<li>Methods used: %s</li>\n", esc(dash(strings.Join(r.Methods, ", "))))
	fmt.Fprintf(&b, "<li>State-changing writes used: %s (canary/disposable objects only, "+
		"explicit opt-in)</li>\n", yesNo(r.WritesUsed))
	b.WriteString("<li>Redirects were not followed out of scope; scope allowlist was checked " +
		"before traffic.</li>\n<li>Credentials, raw canary markers and private values are " +
		"redacted from every artefact; proof is hash-only.</li>\n</ul>\n</section>\n")

	if len(r.Matrix) > 0 {
		b.WriteString("<section aria-labelledby=\"matrix-heading\">\n" +
			"<h2 id=\"matrix-heading\">Authorization matrix (coverage and triage)</h2>\n" +
			"<div class=\"table-wrap\" role=\"region\" aria-label=\"Authorization matrix\" tabindex=\"0\">\n" +
			"<table>\n<caption>Authorization matrix checks</caption>\n<thead><tr>" +
			"<th scope=\"col\">Check</th><th scope=\"col\">Kind</th><th scope=\"col\">Method</th>" +
			"<th scope=\"col\">Verdict</th><th scope=\"col\">Class</th><th scope=\"col\">Reportable</th>" +
			"<th scope=\"col\">Candidate</th><th scope=\"col\">Cleanup verified</th>" +
			"<th scope=\"col\">Detail</th></tr></thead>\n<tbody>\n")
		for _, row := range r.Matrix {
			fmt.Fprintf(&b, "<tr><th scope=\"row\">%s</th><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"+
				"<td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
				esc(row.Name), esc(dash(row.Kind)), esc(row.Method), esc(row.Verdict),
				esc(matrixClassDisplay(row.Class)), yesNo(matrixEffectiveReportable(row)), yesNo(matrixEffectiveCandidate(row)), yesNo(row.CleanupVerified),
				esc(row.Detail))
		}
		b.WriteString("</tbody>\n</table>\n</div>\n")
		warned := false
		for _, row := range r.Matrix {
			if row.CleanupVerified {
				continue
			}
			if !warned {
				b.WriteString("<ul class=\"warnings\">\n")
				warned = true
			}
			fmt.Fprintf(&b, "<li><span aria-hidden=\"true\">⚠</span> Cleanup not verified for <strong>%s</strong> (%s): the test "+
				"object may not have been restored; verify or restore it manually before "+
				"retesting or handing the target back.</li>\n", esc(row.Name), esc(row.Method))
		}
		if warned {
			b.WriteString("</ul>\n")
		}
		b.WriteString("<p>Matrix rows are rendered as supplied; no manifest or " +
			"signature was checked for them and their authenticity is not " +
			"verified by this report.</p>\n")
		b.WriteString("</section>\n")
	}

	if len(r.Excluded) > 0 {
		b.WriteString("<section aria-labelledby=\"triage-heading\">\n" +
			"<h2 id=\"triage-heading\">Triage (not findings)</h2>\n<ul>\n")
		for i, p := range r.Excluded {
			var integrity PackIntegrity
			if i < len(r.ExcludedIntegrity) {
				integrity = r.ExcludedIntegrity[i]
			}
			fmt.Fprintf(&b, "<li>%s — verdict %s; not counted.%s A clean confirming run is "+
				"required before this can be reported as an issue. %s</li>\n",
				esc(p.Finding.Title), esc(p.Oracle.Verdict),
				esc(demotedConfirmedNote(p, integrity)),
				esc(integrityLabel(integrity)))
		}
		b.WriteString("</ul>\n</section>\n")
	}

	if r.Coverage != nil {
		b.WriteString(renderCoverageHTML(r.Coverage))
	}
	if r.CoverageDiff != nil {
		b.WriteString(renderCoverageDiffHTML(r.CoverageDiff))
	}
	if r.CoverageTrend != nil {
		b.WriteString(renderCoverageTrendHTML(r.CoverageTrend))
	}
	if r.Telemetry != nil {
		b.WriteString(renderTelemetryHTML(r.Telemetry))
	}
	if r.FPTriage != nil {
		b.WriteString(renderFPTriageHTML(r.FPTriage))
	}
	if r.NormAudit != nil {
		b.WriteString(renderNormAuditHTML(r.NormAudit))
	}
	if r.MutationAudit != nil {
		b.WriteString(renderMutationAuditHTML(r.MutationAudit))
	}
	if r.MLRanking != nil {
		b.WriteString(renderMLRankingHTML(r.MLRanking))
	}

	b.WriteString(renderGlossaryHTML())

	b.WriteString("<section aria-labelledby=\"limitations-heading\">\n" +
		"<h2 id=\"limitations-heading\">Limitations (honest)</h2>\n<ul>\n" +
		"<li>This report aggregates only the evidence packs and matrix rows supplied to " +
		"it. Absence of a finding means \"not confirmed in the supplied evidence\", " +
		"never \"the application is secure\".</li>\n" +
		"<li>Coverage is bounded by the checks actually run: endpoints, methods, roles " +
		"or object types not exercised were not tested, and field-stripped or encoded " +
		"leaks can leave the oracle INCONCLUSIVE rather than confirmed.</li>\n" +
		"<li>Finding class is derived from each pack's title/OWASP mapping because the " +
		"proof contract carries no class field; severity is the pack's recorded " +
		"severity, not an independent CVSS assessment.</li>\n" +
		"<li>Proof is hash-only by design: hashes bind the report to redacted captures " +
		"but do not show response content. Reviewers who need content should re-run " +
		"the pack's replay script against an authorised target.</li>\n" +
		"<li>Matrix reportable rows without a supplied evidence pack are flagged as a " +
		"gap, not counted; duplicate packs are counted once.</li>\n" +
		"<li>Evidence packs are unsigned. Per finding, the pack-integrity line states " +
		"what was actually established about the pack's manifest/signature (or that " +
		"nothing was supplied to this report): a verified manifest proves the pack " +
		"files match their hash chain, not who produced them, and a signature file " +
		"labelled present-but-not-verified was not checked against any key. Pack " +
		"authenticity is not verified by this report, and pack timestamps are the " +
		"generating tool's attestation, not independently verified.</li>\n" +
		"<li>Results describe the target as tested, with the test identities used; " +
		"production data, other tenants and later deployments may behave differently. " +
		"Retest after remediation (instructions per finding) before closure.</li>\n" +
		"</ul>\n</section>\n")

	b.WriteString("</main>\n<footer>\n<p>Generated by B0LA-HUNT3R. Only confirmed, " +
		"contract-valid evidence packs are findings; candidates, inconclusive checks " +
		"and matrix rows without packs need a clean confirming run and a pack before " +
		"they can be reported as issues.</p>\n</footer>\n</body>\n</html>\n")
	return b.String()
}

// renderMLRankingHTML is the HTML twin of
// RenderMLRankingSection: same validation, same metric
// rows, same honesty lines. An invalid summary (a
// hand-built Report bypassing Build) renders an explicit
// omission, never a silently weakened section.
func renderMLRankingHTML(s *MLRankingSummary) string {
	var b strings.Builder
	b.WriteString("<section aria-labelledby=\"ml-heading\">\n" +
		"<h2 id=\"ml-heading\">Candidate ranking (ML, test-order only)</h2>\n")
	if err := s.Validate(); err != nil {
		b.WriteString("<p>ML ranking summary omitted: it failed validation " +
			"and was not rendered. No ranking claim is made.</p>\n</section>\n")
		return b.String()
	}
	b.WriteString("<p>The ML model ranks test order only: it decides which candidates are " +
		"exercised first, every candidate is still tested, and it does not confirm, " +
		"clear or filter findings. <strong>The model did not confirm any finding in this " +
		"report</strong> — confirmation comes only from the deterministic oracle (canary / " +
		"private-value proof under a second identity, controls clean, second clean run).</p>\n<ul>\n")
	if strings.TrimSpace(s.Model) != "" {
		fmt.Fprintf(&b, "<li>Model: %s</li>\n", esc(s.Model))
	}
	fmt.Fprintf(&b, "<li>Data: %s (synthetic evaluation — an upper bound, not a field "+
		"result or live proof)</li>\n</ul>\n", esc(s.DataLabel))
	b.WriteString("<div class=\"table-wrap\" role=\"region\" aria-label=\"ML ranking metrics\" tabindex=\"0\">\n" +
		"<table>\n<caption>ML ranking metrics (synthetic evaluation)</caption>\n<thead><tr>" +
		"<th scope=\"col\">Metric</th><th scope=\"col\">Value</th></tr></thead>\n<tbody>\n")
	for _, row := range s.mlMetricRows() {
		fmt.Fprintf(&b, "<tr><th scope=\"row\">%s</th><td class=\"num\">%s</td></tr>\n",
			esc(row[0]), esc(row[1]))
	}
	b.WriteString("</tbody>\n</table>\n</div>\n")
	if s.RankedTestsToFirst < s.UnrankedBaseline {
		saving := (1 - s.RankedTestsToFirst/s.UnrankedBaseline) * 100
		fmt.Fprintf(&b, "<p>In this synthetic evaluation, ranked order reached the first "+
			"oracle-confirmed candidate after %s fewer tests than the unranked "+
			"baseline. That is a test-ordering result on synthetic data, not evidence "+
			"about this target.</p>\n", formatPercent1(saving))
	} else {
		b.WriteString("<p>In this synthetic evaluation, ranked order did not beat the " +
			"unranked baseline; no time saving is claimed.</p>\n")
	}
	if s.AUC <= 0.5 {
		b.WriteString("<p>Note: AUC at or below 0.5 is no better than chance on this " +
			"evaluation; the ranking should not be relied on for ordering.</p>\n")
	}
	for _, line := range s.mlCalibrationLines() {
		fmt.Fprintf(&b, "<p>%s</p>\n", esc(line))
	}
	if strings.TrimSpace(s.Notes) != "" {
		fmt.Fprintf(&b, "<p>Notes: %s</p>\n", esc(s.Notes))
	}
	b.WriteString("</section>\n")
	return b.String()
}

// mdUnescape reverses mdEscape/inline for the HTML
// rendering of Markdown-authored retest steps.
func mdUnescape(s string) string {
	s = mdUnescapeReplacer.Replace(s)
	return strings.ReplaceAll(s, "\\\\", "\\")
}

// esc scrubs, then HTML-escapes, a dynamic value.
func esc(s string) string {
	return html.EscapeString(scrub(s))
}

const htmlCSS = `:root {
  color-scheme: light dark;
  --bg: #ffffff; --fg: #1a1a1a; --muted: #555555;
  --border: #cccccc; --surface: #f5f5f5; --accent: #0b5394;
  --warning-bg: #fff4e0; --warning-border: #b26a00;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #14181d; --fg: #e8eaed; --muted: #a7adb5;
    --border: #3a4149; --surface: #1e242c; --accent: #8ab4f8;
    --warning-bg: #3a2c10; --warning-border: #e0a83c;
  }
}
body {
  background: var(--bg); color: var(--fg);
  font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
  line-height: 1.55; margin: 0 auto; max-width: 60rem; padding: 1.5rem 1rem 3rem;
}
h1, h2, h3, h4 { line-height: 1.25; }
/* Dynamic values may be RTL (e.g. Urdu/Arabic client or
   finding text) inside this English (lang="en") chrome:
   plaintext bidi lets each block take its own base
   direction; alignment uses start, not left. */
p, li, td, th, caption, h1, h2, h3, h4 { unicode-bidi: plaintext; }
a { color: var(--accent); }
:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
h2 { border-bottom: 2px solid var(--border); padding-bottom: .3rem; margin-top: 2rem; }
article { border: 1px solid var(--border); border-radius: .5rem; padding: 1rem 1.25rem; margin: 1rem 0; }
code { background: var(--surface); padding: .1em .3em; border-radius: .25rem; overflow-wrap: anywhere; }
.table-wrap { overflow-x: auto; }
table { border-collapse: collapse; margin: 1rem 0; min-width: 100%; }
caption { text-align: start; font-weight: 600; padding: .4rem 0; }
th, td { border: 1px solid var(--border); padding: .4rem .6rem; text-align: start; vertical-align: top; overflow-wrap: anywhere; }
th { background: var(--surface); }
th[scope="row"] { font-weight: 600; }
td.num { text-align: right; }
.warning, .warnings li {
  background: var(--warning-bg); border-left: 4px solid var(--warning-border);
  padding: .6rem .9rem;
}
.skip-link { position: absolute; left: -9999px; }
.skip-link:focus { left: 1rem; top: 1rem; z-index: 1; color: var(--accent); background: var(--surface); padding: .5rem 1rem; }
footer { color: var(--muted); margin-top: 2.5rem; font-size: .9em; }
@media print {
  /* Reset every variable: a dark-scheme reader printing
     otherwise kept dark --muted/--accent on white
     (~2.3:1 / ~2.1:1, below WCAG AA 4.5:1). */
  :root {
    --bg: #ffffff; --fg: #000000; --muted: #444444;
    --surface: #ffffff; --border: #999999; --accent: #0b5394;
    --warning-bg: #ffffff; --warning-border: #8a5200;
  }
  body { max-width: none; }
  article { break-inside: avoid; }
}
@media (forced-colors: active) {
  .warning, .warnings li { border: 1px solid CanvasText; border-left: 4px solid CanvasText; }
}
`
