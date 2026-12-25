package evidence

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// htmlReport renders the evidence pack as a single
// standalone HTML document: inline CSS only, no external
// assets, no scripts, semantic landmarks, a skip link,
// light/dark via prefers-color-scheme and a print
// stylesheet. It carries the same redacted evidence as
// the Markdown report — raw canary markers and auth
// values never appear (markers are masked to hashes
// before escaping, and headers/bodies are never emitted).
func htmlReport(in Input, pack proofcontract.Pack) string {
	d := in.Decision
	class := string(d.Class)
	if class == "" {
		class = "not specified"
	}
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n")
	b.WriteString("<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	fmt.Fprintf(&b, "<title>%s — %s evidence pack</title>\n", escRedacted(in, pack.Finding.Title), esc(ToolName))
	b.WriteString("<style>\n" + htmlCSS + "</style>\n</head>\n<body>\n")
	b.WriteString("<a class=\"skip-link\" href=\"#main\">Skip to main content</a>\n")

	b.WriteString("<header>\n")
	fmt.Fprintf(&b, "<p class=\"eyebrow\">%s %s · evidence pack</p>\n", esc(ToolName), esc(ToolVersion))
	fmt.Fprintf(&b, "<h1>%s</h1>\n", escRedacted(in, pack.Finding.Title))
	fmt.Fprintf(&b, "<p class=\"severity\">Severity: <strong>%s</strong></p>\n", escRedacted(in, pack.Finding.Severity))
	b.WriteString("</header>\n")

	b.WriteString("<main id=\"main\">\n")

	// Summary.
	b.WriteString("<section aria-labelledby=\"summary-heading\">\n")
	b.WriteString("<h2 id=\"summary-heading\">Summary</h2>\n<dl>\n")
	dlRow(&b, in, "Severity", pack.Finding.Severity)
	dlRow(&b, in, "OWASP", pack.Finding.OWASP)
	dlRow(&b, in, "CWE", pack.Finding.CWE)
	if in.Function != nil {
		dlRow(&b, in, "Admin identity (privileged baseline)", in.Function.AdminLabel)
		dlRow(&b, in, "Low-privilege identity", in.Function.LowLabel)
		dlRow(&b, in, "Proof kind", in.Function.ProofKind)
	} else if d.Class == oracle.ClassFunctionLevel {
		dlRow(&b, in, "Admin identity (privileged baseline)", d.OwnerLabel)
		dlRow(&b, in, "Low-privilege identity", d.AccessedAs)
	} else {
		dlRow(&b, in, "Owner identity", d.OwnerLabel)
		dlRow(&b, in, "Accessed as", d.AccessedAs)
	}
	dlRow(&b, in, "Oracle verdict", fmt.Sprintf("%s (rule: %s)", d.Verdict, d.Rule))
	dlRow(&b, in, "Finding class", class)
	dlRow(&b, in, "Reproductions", fmt.Sprintf("%d (second clean run confirmed)", pack.Reproduction.Runs))
	if pack.GeneratedAt != "" {
		dlRow(&b, in, "Generated at", pack.GeneratedAt+" (generating tool's attestation, not independently verified)")
	}
	if stamps := pack.Reproduction.RunTimestamps; len(stamps) > 0 {
		dlRow(&b, in, "Run timestamps", strings.Join(stamps, ", ")+
			" (generating tool's attestation inside the pack, not independently verified)")
	}
	proofHash := pack.ProofValueSHA256()
	proofLabel := "Canary marker SHA-256"
	if pack.Proof != nil && pack.Proof.Kind == proofcontract.ProofKindPrivateValue {
		proofLabel = "Private-value proof SHA-256"
	} else if in.Function != nil {
		proofLabel = "Proof value SHA-256"
	}
	fmt.Fprintf(&b, "<dt>%s</dt><dd><code>%s</code></dd>\n", esc(proofLabel), escRedacted(in, proofHash))
	b.WriteString("</dl>\n")
	b.WriteString("<h3>What happened</h3>\n")
	reason := d.Reason
	if in.Function != nil {
		reason = redactValues(reason, redactValuesFor(in))
	}
	fmt.Fprintf(&b, "<p>%s</p>\n", escRedacted(in, reason))
	b.WriteString("</section>\n")

	// Identity manifest.
	b.WriteString("<section aria-labelledby=\"identities-heading\">\n")
	b.WriteString("<h2 id=\"identities-heading\">Identity manifest</h2>\n<ul>\n")
	if in.Function != nil {
		fmt.Fprintf(&b, "<li>Admin (privileged): %s — credentials redacted, distinct provisioned account</li>\n", escRedacted(in, in.Function.AdminLabel))
		fmt.Fprintf(&b, "<li>Low-privilege: %s — credentials redacted, distinct provisioned account</li>\n", escRedacted(in, in.Function.LowLabel))
	} else if d.Class == oracle.ClassFunctionLevel {
		fmt.Fprintf(&b, "<li>Admin (privileged): %s — credentials redacted, distinct provisioned account</li>\n", escRedacted(in, d.OwnerLabel))
		fmt.Fprintf(&b, "<li>Low-privilege: %s — credentials redacted, distinct provisioned account</li>\n", escRedacted(in, d.AccessedAs))
	} else {
		fmt.Fprintf(&b, "<li>Owner (victim): %s — credentials redacted, distinct provisioned account</li>\n", escRedacted(in, d.OwnerLabel))
		fmt.Fprintf(&b, "<li>Accessed as (attacker): %s — credentials redacted, distinct provisioned account</li>\n", escRedacted(in, d.AccessedAs))
	}
	b.WriteString("<li>Unauthenticated control: no credentials sent</li>\n")
	b.WriteString("</ul>\n</section>\n")

	// Comparison matrix (same legs as the Markdown report).
	b.WriteString("<section aria-labelledby=\"matrix-heading\">\n")
	b.WriteString("<h2 id=\"matrix-heading\">Comparison matrix</h2>\n")
	b.WriteString("<div class=\"table-wrap\"><table>\n")
	b.WriteString("<caption>Cross-identity comparison legs and controls</caption>\n")
	proofCol := "Canary present"
	if in.Function != nil {
		proofCol = "Proof present"
	} else if pack.Proof != nil && pack.Proof.Kind == proofcontract.ProofKindPrivateValue {
		proofCol = "Private value present"
	}
	b.WriteString("<thead><tr><th scope=\"col\">Leg</th><th scope=\"col\">Request</th>" +
		"<th scope=\"col\">Status</th><th scope=\"col\">" + proofCol + "</th></tr></thead>\n<tbody>\n")
	if in.Function != nil {
		for _, leg := range in.Function.Legs {
			matrixRow(&b, in, leg.Name+" ("+leg.Identity+")", upperRedacted(in, leg.Method),
				scrubEvidenceURL(redactValues(leg.URL, redactValuesFor(in))), leg.Status, leg.ProofPresent)
		}
	} else {
		matrixRow(&b, in, "A -> A (owner baseline)",
			upperRedacted(in, in.Baseline.Method), scrubEvidenceURL(redactValues(in.Baseline.URL, redactValuesFor(in))), in.Baseline.Status, "yes (planted)")
		matrixRow(&b, in, "B -> A (cross-identity, run 1)",
			upperRedacted(in, in.First.Exchange.Method), scrubEvidenceURL(redactValues(in.First.Exchange.URL, redactValuesFor(in))), in.First.Exchange.Status,
			"yes at "+fieldPathOr(d))
		matrixRow(&b, in, "B -> A (cross-identity, run 2)",
			upperRedacted(in, in.Second.Exchange.Method), scrubEvidenceURL(redactValues(in.Second.Exchange.URL, redactValuesFor(in))), in.Second.Exchange.Status, "yes")
		if in.AccessedBaseline != nil {
			matrixRow(&b, in, "B -> B (accessed-as baseline)",
				upperRedacted(in, in.AccessedBaseline.Method), scrubEvidenceURL(redactValues(in.AccessedBaseline.URL, redactValuesFor(in))),
				in.AccessedBaseline.Status, "no (own object)")
		} else {
			b.WriteString("<tr><th scope=\"row\">B -&gt; B (accessed-as baseline)</th>" +
				"<td>not captured</td><td>-</td><td>-</td></tr>\n")
		}
		if in.NegativeControl != nil {
			matrixRow(&b, in, "Negative control (junk param)",
				in.NegativeControl.Trace.Method, scrubEvidenceURL(redactValues(in.NegativeControl.Trace.URL, redactValuesFor(in))),
				in.NegativeControl.Exchange.Status, "no (no reflection)")
		}
		if in.Unauthenticated != nil {
			matrixRow(&b, in, "Unauthenticated",
				in.Unauthenticated.Trace.Method, scrubEvidenceURL(redactValues(in.Unauthenticated.Trace.URL, redactValuesFor(in))),
				in.Unauthenticated.Exchange.Status, "no (not public)")
		}
	}
	b.WriteString("</tbody></table></div>\n</section>\n")

	// Redacted evidence exchanges.
	b.WriteString("<section aria-labelledby=\"evidence-heading\">\n")
	b.WriteString("<h2 id=\"evidence-heading\">Evidence (redacted)</h2>\n")
	b.WriteString("<div class=\"table-wrap\"><table>\n")
	b.WriteString("<caption>Recorded exchanges, bound by SHA-256 hash</caption>\n")
	b.WriteString("<thead><tr><th scope=\"col\">Role</th><th scope=\"col\">Identity</th>" +
		"<th scope=\"col\">Request</th><th scope=\"col\">Status</th>" +
		"<th scope=\"col\">Response SHA-256</th></tr></thead>\n<tbody>\n")
	for _, ex := range pack.Exchanges {
		fmt.Fprintf(&b, "<tr><th scope=\"row\">%s</th><td>%s</td><td><code>%s %s</code></td><td>%d</td><td><code>%s</code></td></tr>\n",
			escRedacted(in, ex.Role), escRedacted(in, ex.Identity), escRedacted(in, ex.Method), escRedacted(in, ex.URL), ex.Status, escRedacted(in, ex.ResponseSHA256))
	}
	b.WriteString("</tbody></table></div>\n")
	b.WriteString("<p>Auth values and the raw canary marker are never stored in this pack; " +
		"hashes bind the recorded captures for offline comparison (attest, not prove).</p>\n</section>\n")

	// Reproduction.
	b.WriteString("<section aria-labelledby=\"reproduce-heading\">\n")
	b.WriteString("<h2 id=\"reproduce-heading\">Reproduce</h2>\n")
	if in.Function != nil {
		b.WriteString("<p>Run <code>replay.sh</code> with the low-privilege credential in the environment " +
			"(<code>B0LA_LOW_PRIV_AUTH</code>; optionally <code>B0LA_ADMIN_AUTH</code> for the admin-baseline leg), " +
			"against the authorised lab target only. It replays every captured leg; " +
			"for a state-changing finding only one low-privilege leg auto-runs. " +
			"A vulnerable target serves the privileged function to the low-privilege identity " +
			"(proof value / effect present); a fixed target refuses it (401/403/404).</p>\n</section>\n")
	} else {
		b.WriteString("<p>Run <code>replay.sh</code> with the accessed-as credential in the environment " +
			"(<code>B0LA_ACCESSED_AS_AUTH</code>; optionally <code>B0LA_OWNER_AUTH</code> for the owner-baseline leg), " +
			"against the authorised lab target only. It replays every captured leg; " +
			"for a state-changing finding only one accessed leg auto-runs. ")
		switch d.Class {
		case oracle.ClassObjectDelete:
			b.WriteString("<strong>WARNING: this replays a state-changing delete against " +
				"the canary object — re-plant it first and restore/clean up after.</strong> " +
				"A vulnerable target deletes the owner's object; a fixed target refuses " +
				"(403/404) and the owner's object remains.</p>\n</section>\n")
		case oracle.ClassObjectWrite, oracle.ClassStateTransition:
			b.WriteString("<strong>WARNING: this replays a state-changing write against " +
				"the canary object — restore/clean up after.</strong> A vulnerable target " +
				"alters the owner's object; a fixed target refuses (403/404) and the " +
				"owner's object is unchanged.</p>\n</section>\n")
		case oracle.ClassFunctionLevel:
			b.WriteString("A vulnerable target serves the privileged function to the " +
				"low-privilege identity; a fixed target refuses it (401/403/404).</p>\n</section>\n")
		default:
			b.WriteString("A vulnerable target returns the owner's object (canary marker present); " +
				"a fixed target returns 403/404 without it.</p>\n</section>\n")
		}
	}

	// Write/delete state verification, when present.
	if in.Write != nil {
		w := in.Write
		b.WriteString("<section aria-labelledby=\"state-heading\">\n")
		b.WriteString("<h2 id=\"state-heading\">State verification (write/delete)</h2>\n<dl>\n")
		dlRow(&b, in, "Write replayed as", fmt.Sprintf("%s: %s (canary object only, allow-writes opt-in)",
			d.AccessedAs, w.Method))
		fmt.Fprintf(&b, "<dt>Owner pre-state</dt><dd>status %d, canonical hash <code>%s</code></dd>\n",
			w.PreStatus, escRedacted(in, w.PreStateHash))
		fmt.Fprintf(&b, "<dt>Owner post-state</dt><dd>status %d, canonical hash <code>%s</code></dd>\n",
			w.PostStatus, escRedacted(in, w.PostStateHash))
		dlRow(&b, in, "Cleanup verified", fmt.Sprintf("%v — %s", w.CleanupVerified, w.CleanupDetail))
		b.WriteString("</dl>\n")
		if !w.CleanupVerified {
			b.WriteString("<p role=\"alert\"><strong>WARNING: cleanup was not verified; " +
				"the canary object may be left altered in the target environment.</strong></p>\n")
		}
		b.WriteString("</section>\n")
	}

	// Pack integrity honesty label (parity with Markdown).
	b.WriteString("<section aria-labelledby=\"integrity-heading\">\n")
	b.WriteString("<h2 id=\"integrity-heading\">Pack integrity</h2>\n")
	fmt.Fprintf(&b, "<p>%s</p>\n</section>\n", esc(strings.ReplaceAll(packIntegrityNote, "`", "")))

	// Remediation.
	b.WriteString("<section aria-labelledby=\"fix-heading\">\n")
	b.WriteString("<h2 id=\"fix-heading\">Fix</h2>\n")
	fmt.Fprintf(&b, "<p>%s</p>\n", escRedacted(in, pack.Remediation))
	b.WriteString("</section>\n")

	b.WriteString("</main>\n")
	fmt.Fprintf(&b, "<footer><p>Generated by %s %s. Redaction attested: authorization, cookie and "+
		"canary marker values are never stored in this pack.</p></footer>\n", esc(ToolName), esc(ToolVersion))
	b.WriteString("</body>\n</html>\n")
	return b.String()
}

// esc makes a dynamic value safe for an HTML text node:
// canary markers are masked to their hash first, then the
// HTML-significant characters are escaped. Dynamic values
// are only ever emitted as text, never inside attributes,
// so escaping &, <, > and " is sufficient (and keeps
// apostrophes in titles readable verbatim). Format/bidi
// characters and Unicode line separators fold to spaces
// (lane M 2026-12-25, parity with mdText): an identity
// carrying U+202E visually reorders the rendered report
// text around it, and U+2028 breaks the line — neither
// is escaped by HTML entity escaping.
func esc(s string) string {
	s = scrubCredentialText(replay.MaskCanaries(s))
	s = strings.Map(func(r rune) rune {
		if r == 0x85 || r == '\u2028' || r == '\u2029' ||
			unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	return htmlEscaper.Replace(s)
}

// escRedacted masks proof values before HTML escaping,
// so a private value in any dynamic field (label, leg,
// cleanup detail, remediation) never reaches the report.
func escRedacted(in Input, s string) string {
	return esc(redactValues(s, redactValuesFor(in)))
}

var htmlEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
)

func dlRow(b *strings.Builder, in Input, term, value string) {
	fmt.Fprintf(b, "<dt>%s</dt><dd>%s</dd>\n", esc(term), escRedacted(in, value))
}

func matrixRow(b *strings.Builder, in Input, leg, method, url string, status int, canary string) {
	fmt.Fprintf(b, "<tr><th scope=\"row\">%s</th><td><code>%s %s</code></td><td>%d</td><td>%s</td></tr>\n",
		escRedacted(in, leg), escRedacted(in, method), escRedacted(in, url), status, escRedacted(in, canary))
}

// htmlCSS is the report's only stylesheet — inline, so the
// document is fully standalone. Colour scheme follows the
// reader's prefers-color-scheme; print rules force a
// legible light layout on paper.
const htmlCSS = `:root {
  color-scheme: light dark;
  --bg: #ffffff; --fg: #1a1a1a; --muted: #555555;
  --border: #cccccc; --accent: #b00020; --code-bg: #f2f2f2;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #14161a; --fg: #e8e8e8; --muted: #a8a8a8;
    --border: #3a3f47; --accent: #ff7a7a; --code-bg: #1f232a;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0 auto; max-width: 60rem; padding: 1.5rem 1rem 3rem;
  background: var(--bg); color: var(--fg);
  font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
  line-height: 1.55;
}
.skip-link {
  position: absolute; left: -9999px; top: 0;
  background: var(--bg); color: var(--fg); padding: 0.5rem 1rem;
}
.skip-link:focus { left: 0; }
a:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
header { border-bottom: 2px solid var(--border); padding-bottom: 1rem; }
.eyebrow { color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; margin: 0; }
h1 { margin: 0.4rem 0; font-size: 1.7rem; line-height: 1.25; }
.severity strong { color: var(--accent); text-transform: uppercase; }
section { margin-top: 2rem; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.35rem 1.25rem; }
dt { font-weight: 600; }
dd { margin: 0; overflow-wrap: anywhere; }
code {
  background: var(--code-bg); padding: 0.1em 0.35em; border-radius: 0.25em;
  font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
  overflow-wrap: anywhere;
}
.table-wrap { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
caption { text-align: left; color: var(--muted); padding-bottom: 0.4rem; }
th, td { border: 1px solid var(--border); padding: 0.45rem 0.6rem; text-align: left; vertical-align: top; }
footer { margin-top: 3rem; border-top: 1px solid var(--border); color: var(--muted); }
@media print {
  :root { --bg: #ffffff; --fg: #000000; --muted: #333333; --border: #999999; --code-bg: #eeeeee; }
  body { max-width: none; padding: 0; }
  .skip-link { display: none; }
  section, table, tr { break-inside: avoid; }
  a { color: inherit; text-decoration: none; }
}
`
