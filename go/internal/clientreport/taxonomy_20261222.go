package clientreport

import (
	"fmt"
	"net/url"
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
}

// CompleteTaxonomyDescriptor fills empty descriptor fields
// from what the finding's pack and derived class already
// prove, and returns the completed descriptor. Supplied
// fields always win. Completed, when empty:
//
//   - Method and Path, from the accessed exchange (the
//     path only, through the same URL redaction as the rest
//     of the report — query, fragment, userinfo and
//     token-shaped segments never reach the section);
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
	if strings.TrimSpace(d.Method) == "" || strings.TrimSpace(d.Path) == "" {
		for _, ex := range f.Pack.Exchanges {
			if ex.Role != proofcontract.RoleAccessed {
				continue
			}
			if strings.TrimSpace(d.Method) == "" {
				d.Method = strings.TrimSpace(ex.Method)
			}
			if strings.TrimSpace(d.Path) == "" {
				d.Path = taxonomyPath(ex.URL)
			}
			break
		}
	}
	class := classOf(f)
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
	redacted := safeURL(raw)
	u, err := url.Parse(redacted)
	if err != nil {
		return ""
	}
	return u.EscapedPath()
}

// RenderTaxonomySection renders the Markdown taxonomy
// summary section for a set of confirmed findings: family
// counts and shares (bolataxonomy's fixed reporting order,
// percentages summing to exactly 100.0), then one row per
// finding, in input order, with its family and the
// per-family fix recommendation.
//
// Classification is labelling over findings the oracle has
// already confirmed; it never creates, clears or re-grades
// a finding. A shared-by-design finding is shown visibly
// downgraded — unclassified, marked DOWNGRADED in its row
// and counted separately in the summary lines — never
// folded into a family count. An unclassifiable finding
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
	b.WriteString("Each confirmed finding is grouped by the shape of the authorisation " +
		"check that failed, because each shape has a different fix. Classification " +
		"labels findings the deterministic oracle already confirmed; it does not " +
		"create, clear or re-grade any finding.\n\n")

	if len(inputs) == 0 {
		b.WriteString("No confirmed findings were supplied for taxonomy classification. " +
			"That is not a clean bill of health: it means this section had nothing " +
			"to classify, not that the target was shown to be safe.\n")
		return b.String()
	}

	classifications := make([]bolataxonomy.Classification, 0, len(inputs))
	for _, in := range inputs {
		classifications = append(classifications,
			bolataxonomy.Classify(CompleteTaxonomyDescriptor(in.Finding, in.Descriptor)))
	}
	summary := bolataxonomy.SummarizeClassifications(classifications)

	fmt.Fprintf(&b, "- Findings classified: %d of %d (%d unclassified)\n",
		summary.Classified, summary.Total, summary.Unclassified)
	if summary.SharedByDesign > 0 {
		fmt.Fprintf(&b, "- Shared by design, downgraded (intended sharing, not counted "+
			"in any family): %d\n", summary.SharedByDesign)
	}
	b.WriteString("\n| Family | Findings | Share |\n|---|---:|---:|\n")
	for _, fc := range summary.Families {
		if fc.Count == 0 {
			continue
		}
		fmt.Fprintf(&b, "| %s | %d | %.1f%% |\n", cell(fc.Family), fc.Count, fc.Percent)
	}

	b.WriteString("\n| # | Finding | Family | Fix recommendation |\n|---:|---|---|---|\n")
	for i, in := range inputs {
		c := classifications[i]
		family := cell(c.Family)
		if c.Downgraded {
			family += " — **DOWNGRADED (shared by design)**"
		} else if c.Family == bolataxonomy.FamilyUnclassified && len(c.Reasons) > 0 {
			family += " (" + cell(strings.Join(c.Reasons, "; ")) + ")"
		}
		fmt.Fprintf(&b, "| %d | %s | %s | %s |\n",
			i+1, cell(in.Finding.Pack.Finding.Title), family, cell(c.FixRecommendation))
	}
	b.WriteString("\n")
	return b.String()
}
