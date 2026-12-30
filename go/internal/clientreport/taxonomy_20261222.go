package clientreport

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bolataxonomy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// TaxonomyFindingInput pairs one confirmed client-report
// Finding with the bolataxonomy descriptor that says what
// shape of broken check it was. Finding itself carries no
// descriptor fields (no identifier location, privilege
// direction or shared-by-design flag — the proof contract
// has none), so the caller who ran the test supplies them
// here; nothing about the shape is invented at report time.
//
// Descriptor fields left empty are completed from the
// finding where the pack itself proves them (see
// CompleteTaxonomyDescriptor). IdentifierLocation and
// SharedByDesign are never guessed: a finding with no
// location supplied classifies as unclassified (unless it
// is vertical, where no object need be named), with the
// reason shown, rather than being forced into a family.
type TaxonomyFindingInput struct {
	Finding    Finding
	Descriptor bolataxonomy.Descriptor
	// demoted marks a hand-built finding renderable()
	// already moved to Triage (review 2026-12-26): the
	// section lists it as excluded and never counts it,
	// even though its verdict claims confirmed. Direct
	// callers supply confirmed findings by contract and
	// cannot set it; their inputs are gated on verdict,
	// rule, downgrade class and manifest labelling.
	demoted bool
}

// taxonomyInputs is the Report wiring behind the opt-in
// IncludeTaxonomy flag (2026-12-23): one input per
// confirmed finding, in report (severity) order, with an
// empty descriptor. Renderers complete only the fields
// each pack proves (CompleteTaxonomyDescriptor);
// identifier location and shared-by-design stay unknown
// rather than guessed, so a horizontal finding renders
// unclassified with its reason. Excluded (non-confirmed)
// packs are not fed in — they already appear under
// Triage and must not be double-listed or counted here.
// Findings is confirmed-only by Build's contract, and
// buildTaxonomyModel re-checks the verdict anyway, so a
// hand-built Report cannot promote a refused pack into
// the taxonomy counts through this path.
func (r Report) taxonomyInputs() []TaxonomyFindingInput {
	// Demoted hand-built findings ride along so the
	// section lists them as excluded (lane H); the
	// taxonomy model re-checks and never counts them.
	inputs := make([]TaxonomyFindingInput, 0, len(r.Findings)+len(r.demoted))
	for _, f := range r.Findings {
		inputs = append(inputs, TaxonomyFindingInput{Finding: f})
	}
	for _, f := range r.demoted {
		inputs = append(inputs, TaxonomyFindingInput{Finding: f, demoted: true})
	}
	return inputs
}

// CompleteTaxonomyDescriptor fills empty descriptor fields
// from what the finding's pack and derived class already
// prove, and returns the completed descriptor. Supplied
// fields always win. Completed, when empty:
//
//   - Method and Path, from an accessed exchange (the
//     path only, through the same URL redaction as the rest
//     of the report — query, fragment, userinfo and
//     token-shaped segments never reach the section). The
//     first accessed exchange carrying a real path supplies
//     both fields together, so a stub exchange cannot lend
//     its method to a later exchange's path (or vice versa)
//     and downgrade the classification;
//   - ActionKind, from the derived class (object_read ->
//     read, object_write -> write, object_delete -> delete,
//     state_transition -> custom-action, cache_leak -> read;
//     function_level and access_control leave it to the
//     method, as bolataxonomy derives it);
//   - PrivilegeDirection: vertical for a function_level
//     finding, horizontal otherwise — that is what the
//     derived class already asserts.
//
// IdentifierLocation and SharedByDesign are left exactly as
// supplied. The input finding is not mutated.
func CompleteTaxonomyDescriptor(f Finding, d bolataxonomy.Descriptor) bolataxonomy.Descriptor {
	needMethod := strings.TrimSpace(d.Method) == ""
	needPath := strings.TrimSpace(d.Path) == ""
	if needMethod || needPath {
		firstMethod := ""
		chosenByPath := false
		for _, ex := range f.Pack.Exchanges {
			if ex.Role != proofcontract.RoleAccessed {
				continue
			}
			if firstMethod == "" {
				firstMethod = strings.TrimSpace(ex.Method)
			}
			if !needPath {
				continue
			}
			if path := taxonomyPath(ex.URL); path != "" {
				// Method and path from this one exchange,
				// never mixed across exchanges.
				d.Path = path
				if needMethod {
					d.Method = strings.TrimSpace(ex.Method)
				}
				chosenByPath = true
				break
			}
		}
		if needMethod && !chosenByPath && strings.TrimSpace(d.Method) == "" {
			// No accessed exchange carried a path (the finding
			// will classify unclassified on the missing path),
			// or only the method was needed: the first accessed
			// method is the honest completion.
			d.Method = firstMethod
		}
	}
	// Canonical class, not the supplied label verbatim
	// (wave 12): an empty class completes from the class
	// the pack proves and a disguised spelling folds, as
	// documented above; classOf alone read both as
	// generic access_control.
	class := canonicalFindingClass(f)
	if strings.TrimSpace(d.ActionKind) == "" {
		switch class {
		case "object_read", "cache_leak":
			d.ActionKind = bolataxonomy.ActionRead
		case "object_write":
			d.ActionKind = bolataxonomy.ActionWrite
		case "object_delete":
			d.ActionKind = bolataxonomy.ActionDelete
		case "state_transition":
			d.ActionKind = bolataxonomy.ActionCustomAction
		}
	}
	if strings.TrimSpace(d.PrivilegeDirection) == "" {
		if class == "function_level" {
			d.PrivilegeDirection = bolataxonomy.DirectionVertical
		} else {
			d.PrivilegeDirection = bolataxonomy.DirectionHorizontal
		}
	}
	return d
}

// taxonomyPath reduces an accessed-exchange URL to its
// redacted path for use as a descriptor path. An
// unparseable or path-less URL yields "" so the finding
// classifies unclassified with the reason shown, instead
// of a fabricated route.
func taxonomyPath(raw string) string {
	// Judge the supplied URL first: safeURL's redaction folds
	// an empty, host-only or unparseable URL to "/", which
	// would fabricate a root route and let the finding
	// classify (or info-downgrade as shared) on a path the
	// pack never proved. A genuine "/" path is kept.
	parsed, err := url.Parse(strings.TrimSpace(scrub(raw)))
	if err != nil || parsed.EscapedPath() == "" {
		return ""
	}
	u, err := url.Parse(safeURL(raw))
	if err != nil {
		return ""
	}
	return u.EscapedPath()
}

// taxonomyFamilyDisplay is the client-facing family
// name: plain English first (what shape of check failed,
// in words a non-engineer can act on), the stable machine
// code in parentheses so an engineer can still grep for
// it — the same discipline as classDisplay. A screen
// reader otherwise reads "direct-object" with no meaning
// attached, and a client should not need the taxonomy
// table memorised to follow their own report.
var taxonomyFamilyDisplayNames = map[string]string{
	bolataxonomy.FamilyUnauthenticatedObject: "No-login object access — object reachable with no identity (unauthenticated-object)",
	bolataxonomy.FamilyVerticalFunction:      "Privileged function — lower-privilege identity reached a higher-privilege function (vertical-function)",
	bolataxonomy.FamilyGraphQLGlobalID:       "GraphQL global ID — object reached through its global identifier (graphql-global-id)",
	bolataxonomy.FamilyBatchElement:          "Batch element — one item in a batch was not checked (batch-element)",
	bolataxonomy.FamilyNestedObject:          "Nested object — child object under a checked parent was not checked (nested-object)",
	bolataxonomy.FamilyActionLevel:           "Action on another identity's object — a state-changing action was not re-checked (action-level)",
	bolataxonomy.FamilyDirectObject:          "Direct object — another identity's object reached by naming its ID (direct-object)",
	bolataxonomy.FamilyUnclassified:          "Unclassified — shape not established (unclassified)",
}

func taxonomyFamilyDisplay(family string) string {
	if s, ok := taxonomyFamilyDisplayNames[family]; ok {
		return s
	}
	return family
}

// taxonomyTitle is the finding title for a taxonomy row:
// an empty/whitespace title is labelled, never a blank
// cell a reader cannot tell apart from a rendering bug.
func taxonomyTitle(f Finding) string {
	if strings.TrimSpace(scrub(f.Pack.Finding.Title)) == "" {
		return "(untitled finding)"
	}
	return f.Pack.Finding.Title
}

// taxonomyRow is one unique confirmed finding and its
// classification, in input order.
type taxonomyRow struct {
	input          TaxonomyFindingInput
	classification bolataxonomy.Classification
}

// taxonomyModel is the single counted truth both taxonomy
// renderers (Markdown and HTML) present, so the two
// deliverables can never tell the client different
// stories about the same supplied findings.
type taxonomyModel struct {
	rows                []taxonomyRow // unique confirmed findings only
	excluded            []TaxonomyFindingInput
	duplicates          int
	summary             bolataxonomy.Summary
	sharedNotDowngraded int
}

// buildTaxonomyModel enforces, at render time, the
// precondition the section's prose asserts (Lane G
// 2026-12-23): only a pack whose oracle verdict is
// confirmed may be classified or counted. Before this, a
// refused/inconclusive pack handed to the section was
// rendered as a confirmed finding in a family count and
// share — the exact promotion the rest of the report
// refuses to make. Non-confirmed inputs are listed as
// excluded, never classified. Exact duplicates (same
// duplicateKey Build uses) are counted once, with the
// duplicate count stated, so re-supplying one finding
// cannot inflate a family or a share.
// taxonomyCountable is the section's gate: not demoted
// by the report renderer, confirmed verdict, no
// non-confirming rule, no downgrade class (supplied or
// derived), no failed/conflicting manifest labelling.
// Reproduction/identity proof elements are the pack
// contract's and the report renderer's bar; a direct
// taxonomy input is a confirmed finding by contract and
// may carry a minimal pack stub for classification.
func taxonomyCountable(in TaxonomyFindingInput) bool {
	f := in.Finding
	return !in.demoted &&
		strings.TrimSpace(scrub(f.Pack.Oracle.Verdict)) == proofcontract.VerdictConfirmed &&
		!disguisedNonConfirmingRule(f.Pack.Oracle.Rule) &&
		!disguisedNonReportableClass(f.Class) &&
		canonicalFindingClass(f) != "cache_leak" &&
		deriveClass(f.Pack) != "cache_leak" &&
		f.Integrity.Manifest != ManifestInvalid &&
		f.Integrity.Manifest != ManifestConflicting
}

func buildTaxonomyModel(inputs []TaxonomyFindingInput) taxonomyModel {
	var m taxonomyModel
	seen := map[string]bool{}
	classifications := make([]bolataxonomy.Classification, 0, len(inputs))
	// Valid findings first (review 2026-12-26): a
	// demoted copy of the same proof arriving first must
	// not bury the real finding as a "duplicate", and
	// the gate is the full confirmation bar
	// (taxonomyCountable), not the raw verdict alone.
	ordered := append([]TaxonomyFindingInput(nil), inputs...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return taxonomyCountable(ordered[i]) &&
			!taxonomyCountable(ordered[j])
	})
	for _, in := range ordered {
		key := duplicateKey(in.Finding.Pack)
		if seen[key] {
			m.duplicates++
			continue
		}
		seen[key] = true
		if !taxonomyCountable(in) {
			// Confirmed beside a known non-confirming
			// rule is a relabelled pack (lane AY
			// 2026-12-24); single-run, same-identity,
			// downgrade-class and untrusted-manifest
			// claims join it (review 2026-12-26):
			// excluded like a refused one, never
			// classified or counted in a family.
			m.excluded = append(m.excluded, in)
			continue
		}
		in.Finding.Class = canonicalFindingClass(in.Finding)
		c := bolataxonomy.Classify(
			CompleteTaxonomyDescriptor(in.Finding, in.Descriptor))
		m.rows = append(m.rows, taxonomyRow{input: in, classification: c})
		classifications = append(classifications, c)
		if in.Descriptor.SharedByDesign && !c.Downgraded {
			m.sharedNotDowngraded++
		}
	}
	m.summary = bolataxonomy.SummarizeClassifications(classifications)
	return m
}

// taxonomyVerdictLabel is the plain verdict text for an
// excluded input: the recorded verdict, or an explicit
// "no verdict recorded" — never a blank that could read
// as confirmed.
func taxonomyVerdictLabel(in TaxonomyFindingInput) string {
	if v := strings.TrimSpace(in.Finding.Pack.Oracle.Verdict); v != "" {
		return v
	}
	return "no verdict recorded"
}

const taxonomyIntro = "Each confirmed finding is grouped by the shape of the authorisation " +
	"check that failed, because each shape has a different fix. Classification " +
	"labels findings the deterministic oracle already confirmed; it does not " +
	"create, clear or re-grade any finding. These families are B0LA-HUNT3R's " +
	"own operational grouping, informed by published BOLA research; they are " +
	"not that research's exact family scheme, and the shares below describe " +
	"only the confirmed findings supplied here, not any wider population."

const taxonomyEmptyLine = "No confirmed findings were supplied for taxonomy classification. " +
	"That is not a clean bill of health: it means this section had nothing " +
	"to classify, not that the target was shown to be safe."

// RenderTaxonomySection renders the Markdown taxonomy
// summary section for a set of confirmed findings: family
// counts and shares (bolataxonomy's fixed reporting order,
// percentages of the confirmed findings supplied summing
// to exactly 100.0), then one row per finding, in input
// order, with its family and the per-family fix
// recommendation.
//
// Classification is labelling over findings the oracle has
// already confirmed; it never creates, clears or re-grades
// a finding. An input whose pack verdict is not confirmed
// is not classified or counted at all (see
// buildTaxonomyModel); it is listed as excluded. Exact
// duplicates are counted once and the duplicate count is
// stated. A shared-by-design finding is shown visibly
// downgraded — unclassified, marked DOWNGRADED in its row
// and counted separately in the summary lines — never
// folded into a family count. A shared-by-design flag on an
// invalid descriptor is shown as explicitly not downgraded
// (bolataxonomy precedence: bad data is never info-graded),
// in its row and in the summary lines. An unclassifiable finding
// (missing descriptor fields) is likewise shown as
// unclassified with its reasons, not dropped.
//
// Deterministic for the same inputs: family order is
// bolataxonomy's fixed order, per-finding rows follow
// input order, and no clock or map iteration reaches the
// output. Inputs are not mutated. All operator text
// (finding titles, reasons) passes through the same
// scrubbing and Markdown escaping as the rest of the
// report. An empty input renders the section header with
// an explicit no-findings line — which is not a clean bill
// of health — and no tables.
func RenderTaxonomySection(inputs []TaxonomyFindingInput) string {
	var b strings.Builder
	b.WriteString("## Finding taxonomy (shape of the broken check)\n\n")
	b.WriteString(taxonomyIntro + "\n\n")

	if len(inputs) == 0 {
		b.WriteString(taxonomyEmptyLine + "\n")
		return b.String()
	}
	m := buildTaxonomyModel(inputs)
	if len(m.rows) == 0 {
		b.WriteString(taxonomyEmptyLine + "\n\n")
		writeTaxonomyExcludedMD(&b, m)
		writeTaxonomyDuplicatesMD(&b, m)
		return b.String()
	}

	fmt.Fprintf(&b, "- Confirmed findings classified: %d of %d confirmed supplied (%d unclassified)\n",
		m.summary.Classified, m.summary.Total, m.summary.Unclassified)
	if m.summary.SharedByDesign > 0 {
		fmt.Fprintf(&b, "- Shared by design, downgraded (intended sharing, not counted "+
			"in any family): %d\n", m.summary.SharedByDesign)
	}
	if m.sharedNotDowngraded > 0 {
		fmt.Fprintf(&b, "- Shared by design but not downgraded (invalid descriptor; "+
			"fix the descriptor fields to classify): %d\n", m.sharedNotDowngraded)
	}
	writeTaxonomyExcludedMD(&b, m)
	writeTaxonomyDuplicatesMD(&b, m)
	b.WriteString("\n| Family (plain English) | Findings | Share of confirmed supplied |\n|---|---:|---:|\n")
	for _, fc := range m.summary.Families {
		if fc.Count == 0 {
			continue
		}
		fmt.Fprintf(&b, "| %s | %d | %.1f%% |\n",
			cell(taxonomyFamilyDisplay(fc.Family)), fc.Count, fc.Percent)
	}

	b.WriteString("\n| # | Finding | Family (plain English) | Fix recommendation |\n|---:|---|---|---|\n")
	for i, row := range m.rows {
		c := row.classification
		family := cell(taxonomyFamilyDisplay(c.Family))
		if c.Downgraded {
			family += " — **DOWNGRADED (shared by design)**"
		} else if row.input.Descriptor.SharedByDesign {
			family += " — shared by design, not downgraded (invalid descriptor"
			if len(c.Reasons) > 0 {
				family += ": " + cell(strings.Join(c.Reasons, "; "))
			}
			family += ")"
		} else if c.Family == bolataxonomy.FamilyUnclassified && len(c.Reasons) > 0 {
			family += " (" + cell(strings.Join(c.Reasons, "; ")) + ")"
		}
		fmt.Fprintf(&b, "| %d | %s | %s | %s |\n",
			i+1, cell(taxonomyTitle(row.input.Finding)), family, cell(c.FixRecommendation))
	}
	b.WriteString("\n")
	return b.String()
}

func writeTaxonomyExcludedMD(b *strings.Builder, m taxonomyModel) {
	if len(m.excluded) == 0 {
		return
	}
	parts := make([]string, 0, len(m.excluded))
	for _, in := range m.excluded {
		parts = append(parts, fmt.Sprintf("%s (verdict: %s)",
			inline(taxonomyTitle(in.Finding)), inline(taxonomyVerdictLabel(in))))
	}
	fmt.Fprintf(b, "- Not classified and not counted (not confirmed): %d — %s. "+
		"A clean confirming run is required before any of these can be "+
		"reported or grouped as a finding.\n",
		len(m.excluded), strings.Join(parts, "; "))
}

func writeTaxonomyDuplicatesMD(b *strings.Builder, m taxonomyModel) {
	if m.duplicates > 0 {
		fmt.Fprintf(b, "- Duplicate supplied finding(s) counted once: %d\n", m.duplicates)
	}
}

// RenderTaxonomySectionHTML is the HTML twin of
// RenderTaxonomySection: same counted model
// (buildTaxonomyModel), same honesty lines, accessible
// tables (caption, scope, labelled scroll regions) in
// the same discipline as the rest of the HTML report.
// Before this the taxonomy section existed only as
// Markdown, so an HTML client deliverable silently had
// no taxonomy at all. It renders one <section> for
// embedding in the standalone HTML report; every dynamic
// value passes esc() (scrub, then HTML-escape).
func RenderTaxonomySectionHTML(inputs []TaxonomyFindingInput) string {
	var b strings.Builder
	b.WriteString("<section aria-labelledby=\"taxonomy-heading\">\n" +
		"<h2 id=\"taxonomy-heading\">Finding taxonomy (shape of the broken check)</h2>\n")
	fmt.Fprintf(&b, "<p>%s</p>\n", esc(taxonomyIntro))
	if len(inputs) == 0 {
		fmt.Fprintf(&b, "<p>%s</p>\n</section>\n", esc(taxonomyEmptyLine))
		return b.String()
	}
	m := buildTaxonomyModel(inputs)
	if len(m.rows) == 0 {
		fmt.Fprintf(&b, "<p>%s</p>\n", esc(taxonomyEmptyLine))
		writeTaxonomyExcludedHTML(&b, m)
		writeTaxonomyDuplicatesHTML(&b, m)
		b.WriteString("</section>\n")
		return b.String()
	}
	b.WriteString("<ul>\n")
	fmt.Fprintf(&b, "<li>Confirmed findings classified: %d of %d confirmed supplied (%d unclassified)</li>\n",
		m.summary.Classified, m.summary.Total, m.summary.Unclassified)
	if m.summary.SharedByDesign > 0 {
		fmt.Fprintf(&b, "<li>Shared by design, downgraded (intended sharing, not counted "+
			"in any family): %d</li>\n", m.summary.SharedByDesign)
	}
	if m.sharedNotDowngraded > 0 {
		fmt.Fprintf(&b, "<li>Shared by design but not downgraded (invalid descriptor; "+
			"fix the descriptor fields to classify): %d</li>\n", m.sharedNotDowngraded)
	}
	b.WriteString("</ul>\n")
	writeTaxonomyExcludedHTML(&b, m)
	writeTaxonomyDuplicatesHTML(&b, m)

	b.WriteString("<div class=\"table-wrap\" role=\"region\" aria-label=\"Finding taxonomy family counts\" tabindex=\"0\">\n" +
		"<table>\n<caption>Confirmed findings by taxonomy family</caption>\n<thead><tr>" +
		"<th scope=\"col\">Family (plain English)</th><th scope=\"col\">Findings</th>" +
		"<th scope=\"col\">Share of confirmed supplied</th></tr></thead>\n<tbody>\n")
	for _, fc := range m.summary.Families {
		if fc.Count == 0 {
			continue
		}
		fmt.Fprintf(&b, "<tr><th scope=\"row\">%s</th><td class=\"num\">%d</td><td class=\"num\">%.1f%%</td></tr>\n",
			esc(taxonomyFamilyDisplay(fc.Family)), fc.Count, fc.Percent)
	}
	b.WriteString("</tbody>\n</table>\n</div>\n")

	b.WriteString("<div class=\"table-wrap\" role=\"region\" aria-label=\"Finding taxonomy by finding\" tabindex=\"0\">\n" +
		"<table>\n<caption>Taxonomy family and fix recommendation per confirmed finding</caption>\n<thead><tr>" +
		"<th scope=\"col\">#</th><th scope=\"col\">Finding</th>" +
		"<th scope=\"col\">Family (plain English)</th><th scope=\"col\">Fix recommendation</th></tr></thead>\n<tbody>\n")
	for i, row := range m.rows {
		c := row.classification
		family := esc(taxonomyFamilyDisplay(c.Family))
		if c.Downgraded {
			family += " — <strong>DOWNGRADED (shared by design)</strong>"
		} else if row.input.Descriptor.SharedByDesign {
			family += " — shared by design, not downgraded (invalid descriptor"
			if len(c.Reasons) > 0 {
				family += ": " + esc(strings.Join(c.Reasons, "; "))
			}
			family += ")"
		} else if c.Family == bolataxonomy.FamilyUnclassified && len(c.Reasons) > 0 {
			family += " (" + esc(strings.Join(c.Reasons, "; ")) + ")"
		}
		fmt.Fprintf(&b, "<tr><th scope=\"row\">%d</th><td>%s</td><td>%s</td><td>%s</td></tr>\n",
			i+1, esc(taxonomyTitle(row.input.Finding)), family, esc(c.FixRecommendation))
	}
	b.WriteString("</tbody>\n</table>\n</div>\n</section>\n")
	return b.String()
}

func writeTaxonomyExcludedHTML(b *strings.Builder, m taxonomyModel) {
	if len(m.excluded) == 0 {
		return
	}
	b.WriteString("<p>Not classified and not counted (not confirmed):</p>\n<ul>\n")
	for _, in := range m.excluded {
		fmt.Fprintf(b, "<li>%s (verdict: %s)</li>\n",
			esc(taxonomyTitle(in.Finding)), esc(taxonomyVerdictLabel(in)))
	}
	b.WriteString("</ul>\n<p>A clean confirming run is required before any of " +
		"these can be reported or grouped as a finding.</p>\n")
}

func writeTaxonomyDuplicatesHTML(b *strings.Builder, m taxonomyModel) {
	if m.duplicates > 0 {
		fmt.Fprintf(b, "<p>Duplicate supplied finding(s) counted once: %d.</p>\n", m.duplicates)
	}
}
