package clientreport

// Lane G 2026-12-23: client-report accessibility /
// plain-English + taxonomy section honesty.
//
// Adversarial finding that drove this file: a REFUSED
// pack supplied twice to RenderTaxonomySection rendered
// as "Findings classified: 2 of 2", family count 2,
// share 100.0% — a non-confirmed check promoted to
// confirmed findings by the one section whose prose says
// it only labels what the oracle confirmed. Duplicates
// inflated counts/shares the same way. The section also
// existed only as Markdown (an HTML deliverable silently
// had no taxonomy), family names were bare machine codes,
// and the main report printed programmer booleans
// (true/false) and unexplained jargon (BOLA/BFLA/canary/
// oracle/SHA-256) to the client.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bolataxonomy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

func taxonomyInput(title, verdict string) TaxonomyFindingInput {
	f := taxonomyFinding(title, "object_read", "GET",
		"https://lab.example/api/documents/42")
	f.Pack.Oracle.Verdict = verdict
	return TaxonomyFindingInput{
		Finding:    f,
		Descriptor: bolataxonomy.Descriptor{IdentifierLocation: bolataxonomy.LocationPath},
	}
}

func TestLaneGPlainTaxonomyRefusedNeverClassified(t *testing.T) {
	refused := taxonomyInput("BOLA: bob accessed alice's document",
		proofcontract.VerdictRefused)
	for name, out := range map[string]string{
		"md":   RenderTaxonomySection([]TaxonomyFindingInput{refused, refused}),
		"html": RenderTaxonomySectionHTML([]TaxonomyFindingInput{refused, refused}),
	} {
		for _, want := range []string{
			"No confirmed findings were supplied",
			"not a clean bill of health",
			"Not classified and not counted (not confirmed)",
			"verdict: refused",
			"Duplicate supplied finding(s) counted once: 1",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q\n---\n%s", name, want, out)
			}
		}
		for _, unwanted := range []string{
			"(direct-object)", "100.0%", "classified: 2", "classified: 1",
		} {
			if strings.Contains(out, unwanted) {
				t.Errorf("%s promotes a refused pack: contains %q\n---\n%s",
					name, unwanted, out)
			}
		}
	}
}

func TestLaneGPlainTaxonomyMixedConfirmedExcludedDuplicate(t *testing.T) {
	confirmed := taxonomyInput("BOLA: bob accessed alice's document",
		proofcontract.VerdictConfirmed)
	inconclusive := taxonomyInput("BOLA: bob accessed alice's other document",
		proofcontract.VerdictInconclusive)
	noVerdict := taxonomyInput("BOLA: bob accessed alice's third document", "")
	inputs := []TaxonomyFindingInput{confirmed, confirmed, inconclusive, noVerdict}
	for name, out := range map[string]string{
		"md":   RenderTaxonomySection(inputs),
		"html": RenderTaxonomySectionHTML(inputs),
	} {
		for _, want := range []string{
			// Denominator is confirmed supplied only: the
			// duplicate and the two non-confirmed inputs
			// must not dilute or inflate the share.
			"Confirmed findings classified: 1 of 1 confirmed supplied (0 unclassified)",
			"(direct-object)",
			"100.0%",
			"Share of confirmed supplied",
			"Not classified and not counted (not confirmed)",
			"verdict: inconclusive",
			"verdict: no verdict recorded",
			"Duplicate supplied finding(s) counted once: 1",
			// Plain English first, machine code kept.
			"Direct object — another identity", // apostrophe is HTML-escaped in the twin
			"object reached by naming its ID (direct-object)",
			// Operational-taxonomy honesty (client-deliverables
			// doc: reports must say it is not the paper's scheme).
			"exact family scheme", // apostrophe HTML-escaped in twin
			"only the confirmed findings supplied here",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q\n---\n%s", name, want, out)
			}
		}
		if strings.Contains(out, "(direct-object) | 2") ||
			strings.Contains(out, ">2<") {
			t.Errorf("%s double-counted the duplicate\n---\n%s", name, out)
		}
	}
}

func TestLaneGPlainTaxonomyHTMLAccessibleAndEscaped(t *testing.T) {
	in := taxonomyInput("BOLA: <script>alert(1)</script> accessed alice's document",
		proofcontract.VerdictConfirmed)
	out := RenderTaxonomySectionHTML([]TaxonomyFindingInput{in})
	for _, want := range []string{
		`<section aria-labelledby="taxonomy-heading">`,
		`<h2 id="taxonomy-heading">Finding taxonomy (shape of the broken check)</h2>`,
		`aria-label="Finding taxonomy family counts"`,
		`aria-label="Finding taxonomy by finding"`,
		`<caption>Confirmed findings by taxonomy family</caption>`,
		`<caption>Taxonomy family and fix recommendation per confirmed finding</caption>`,
		`<th scope="col">Family (plain English)</th>`,
		`<th scope="row">Direct object`,
		`&lt;script&gt;`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("html taxonomy missing %q\n---\n%s", want, out)
		}
	}
	if strings.Contains(out, "<script>alert") {
		t.Errorf("html taxonomy injected markup\n---\n%s", out)
	}
	// Every th scoped, every table captioned (same lock as
	// the main HTML report).
	n := strings.Count(out, "<th ") + strings.Count(out, "<th>")
	scoped := strings.Count(out, `<th scope="col">`) + strings.Count(out, `<th scope="row">`)
	if n != scoped {
		t.Errorf("%d th but %d scoped", n, scoped)
	}
	if strings.Count(out, "<table>") != strings.Count(out, "<caption>") {
		t.Error("taxonomy tables/captions mismatch")
	}
	// Empty input: honest line, no table, still a section.
	empty := RenderTaxonomySectionHTML(nil)
	if !strings.Contains(empty, "not a clean bill of health") ||
		strings.Contains(empty, "<table>") {
		t.Errorf("empty html taxonomy dishonest:\n%s", empty)
	}
}

func TestLaneGPlainTaxonomyUntitledAndSharedHTML(t *testing.T) {
	shared := taxonomyInput("", proofcontract.VerdictConfirmed)
	shared.Descriptor.SharedByDesign = true
	md := RenderTaxonomySection([]TaxonomyFindingInput{shared})
	htmlOut := RenderTaxonomySectionHTML([]TaxonomyFindingInput{shared})
	for name, out := range map[string]string{"md": md, "html": htmlOut} {
		if !strings.Contains(out, "(untitled finding)") ||
			!strings.Contains(out, "DOWNGRADED (shared by design)") {
			t.Errorf("%s untitled/shared row not labelled\n---\n%s", name, out)
		}
	}
	if !strings.Contains(htmlOut, "<strong>DOWNGRADED (shared by design)</strong>") {
		t.Errorf("html downgrade not strong text:\n%s", htmlOut)
	}
}

func TestLaneGPlainYesNoBooleansAndGlossary(t *testing.T) {
	r, err := Build(Input{
		Packs:  []proofcontract.Pack{bolaPack(), bflaPack()},
		Matrix: matrixRows(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"md": Markdown(r), "html": HTML(r)} {
		for _, want := range []string{
			"second clean run confirmed: yes",
			"State-changing writes used: no",
			"Words used in this report",
			"BOLA (Broken Object Level Authorization)",
			"BFLA (Broken Function Level Authorization)",
			"SHA-256 hash",
			"Only confirmed findings are counted as findings",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
		// No programmer booleans anywhere a client reads.
		// (aria-hidden="true" is markup, not report text.)
		scrubbed := strings.ReplaceAll(out, `aria-hidden="true"`, "")
		for _, unwanted := range []string{": true", ": false", "| true", "| false",
			"<td>true</td>", "<td>false</td>"} {
			if strings.Contains(scrubbed, unwanted) {
				t.Errorf("%s still prints boolean literal %q", name, unwanted)
			}
		}
	}
	md, htmlOut := Markdown(r), HTML(r)
	// Matrix yes/no cells (reportable yes, candidate no...).
	if !strings.Contains(md, "| yes | no | yes |") {
		t.Errorf("markdown matrix booleans not yes/no:\n%s", md)
	}
	if !strings.Contains(htmlOut, "<td>yes</td><td>no</td><td>yes</td>") {
		t.Errorf("html matrix booleans not yes/no:\n%s", htmlOut)
	}
	// Glossary is a definition list in HTML; finding
	// articles are labelled by their own headings.
	for _, want := range []string{
		`<section aria-labelledby="glossary-heading">`,
		"<dl>", "<dt><strong>Canary</strong></dt>",
		`<article aria-labelledby="finding-f1-heading">`,
		`<h3 id="finding-f1-heading">F1.`,
		`<article aria-labelledby="finding-f2-heading">`,
	} {
		if !strings.Contains(htmlOut, want) {
			t.Errorf("html missing %q", want)
		}
	}
	// Glossary sits before Limitations in both formats.
	if strings.Index(md, "## Words used in this report") >
		strings.Index(md, "## Limitations (honest)") {
		t.Error("markdown glossary after limitations")
	}
	if strings.Index(htmlOut, "glossary-heading") >
		strings.Index(htmlOut, "limitations-heading") {
		t.Error("html glossary after limitations")
	}
}
