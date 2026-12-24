package clientreport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Wiring tests (2026-12-23): the taxonomy section was a
// library renderer with no caller. IncludeTaxonomy is
// the opt-in that puts it into Markdown and HTML; off
// (the default) the report must be exactly as before.

func TestTaxonomySectionOptInOffByDefault(t *testing.T) {
	r, err := Build(Input{Packs: []proofcontract.Pack{bolaPack(), bflaPack()}})
	if err != nil {
		t.Fatal(err)
	}
	if r.IncludeTaxonomy {
		t.Fatal("IncludeTaxonomy defaulted on")
	}
	for name, out := range map[string]string{"md": Markdown(r), "html": HTML(r)} {
		if strings.Contains(out, "Finding taxonomy") {
			t.Errorf("%s: taxonomy section rendered without opt-in", name)
		}
	}
}

func TestTaxonomySectionWiredIntoMarkdownAndHTML(t *testing.T) {
	refused := bolaPack()
	refused.Canary.MarkerSHA256 = hashC
	refused.Finding.Title = "BOLA: refused other object"
	refused.Oracle.Verdict = proofcontract.VerdictRefused
	r, err := Build(Input{
		Packs:           []proofcontract.Pack{bolaPack(), bflaPack(), refused},
		IncludeTaxonomy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !r.IncludeTaxonomy || len(r.Findings) != 2 || len(r.Excluded) != 1 {
		t.Fatalf("taxonomy=%v findings=%d excluded=%d",
			r.IncludeTaxonomy, len(r.Findings), len(r.Excluded))
	}

	md := Markdown(r)
	for _, want := range []string{
		"## Finding taxonomy (shape of the broken check)",
		// BFLA classifies vertical from pack-proven fields;
		// the horizontal read has no identifier location in
		// its pack, so it is unclassified with the reason —
		// never guessed into direct-object.
		"Confirmed findings classified: 1 of 2 confirmed supplied (1 unclassified)",
		"Privileged function",
		"(vertical-function)",
		"Unclassified — shape not established (unclassified) (unclassified: identifier location is empty)",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	if strings.Contains(md, "(direct-object)") {
		t.Error("markdown guessed a direct-object family with no identifier location")
	}
	// Placement: after the findings/fix sections, before
	// Methodology; the refused pack stays in Triage only
	// (its title appears once, never in taxonomy counts).
	taxAt := strings.Index(md, "## Finding taxonomy")
	methAt := strings.Index(md, "## Methodology")
	if taxAt < 0 || methAt < 0 || taxAt > methAt {
		t.Errorf("taxonomy placement: taxonomy=%d methodology=%d", taxAt, methAt)
	}
	if n := strings.Count(md, "refused other object"); n != 1 {
		t.Errorf("refused title appears %d times, want 1 (Triage only)", n)
	}
	if strings.Contains(md, "Not classified and not counted") {
		t.Error("excluded pack double-listed in taxonomy section")
	}

	html := HTML(r)
	for _, want := range []string{
		`<section aria-labelledby="taxonomy-heading">`,
		`<h2 id="taxonomy-heading">Finding taxonomy (shape of the broken check)</h2>`,
		"Confirmed findings classified: 1 of 2 confirmed supplied (1 unclassified)",
		"(vertical-function)",
		"identifier location is empty",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(html, "(direct-object)") {
		t.Error("html guessed a direct-object family with no identifier location")
	}
	if taxAt, methAt := strings.Index(html, "taxonomy-heading"),
		strings.Index(html, "methodology-heading"); taxAt < 0 || taxAt > methAt {
		t.Errorf("html taxonomy placement: taxonomy=%d methodology=%d", taxAt, methAt)
	}
	// Same counted story in both formats, deterministic.
	if Markdown(r) != md || HTML(r) != html {
		t.Error("taxonomy wiring not deterministic")
	}
}

func TestTaxonomySectionWiredEmptyAndHandBuilt(t *testing.T) {
	// Matrix-only report with the flag on: the section is
	// present and honest about having nothing to classify.
	r, err := Build(Input{Matrix: matrixRows(), IncludeTaxonomy: true})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"md": Markdown(r), "html": HTML(r)} {
		if !strings.Contains(out, "Finding taxonomy") ||
			!strings.Contains(out, "No confirmed findings were supplied for taxonomy classification") ||
			!strings.Contains(out, "not a clean bill of health") {
			t.Errorf("%s: empty taxonomy section missing or dishonest", name)
		}
	}

	// A hand-built Report bypassing Build cannot promote a
	// refused pack into the taxonomy counts: the section
	// re-checks the verdict and lists it as excluded.
	refused := bolaPack()
	refused.Oracle.Verdict = proofcontract.VerdictRefused
	hand := Report{
		IncludeTaxonomy: true,
		Findings:        []Finding{{Pack: refused, Class: "object_read"}},
	}
	md := Markdown(hand)
	if !strings.Contains(md, "Not classified and not counted (not confirmed): 1") ||
		strings.Contains(md, "Confirmed findings classified: 1") {
		t.Errorf("hand-built refused finding promoted:\n%s", md)
	}
	if html := HTML(hand); !strings.Contains(html,
		"Not classified and not counted (not confirmed):") {
		t.Error("html hand-built refused finding not excluded")
	}
}
