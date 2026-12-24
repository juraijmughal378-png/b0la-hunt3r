package clientreport

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bolataxonomy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

func taxonomyFinding(title, class, method, url string) Finding {
	return Finding{
		Class: class,
		Pack: proofcontract.Pack{
			Finding: proofcontract.Finding{Title: title, Severity: "high"},
			Oracle:  proofcontract.Oracle{Verdict: proofcontract.VerdictConfirmed},
			Exchanges: []proofcontract.Exchange{
				{Role: proofcontract.RoleAccessed, Method: method, URL: url},
			},
		},
	}
}

func mixedTaxonomyInputs() []TaxonomyFindingInput {
	return []TaxonomyFindingInput{
		{
			Finding: taxonomyFinding("BOLA: bob accessed alice's document",
				"object_read", "GET", "https://lab.example/api/documents/42?token=secret"),
			Descriptor: bolataxonomy.Descriptor{IdentifierLocation: bolataxonomy.LocationPath},
		},
		{
			Finding: taxonomyFinding("BOLA: bob modified alice's document",
				"object_write", "PUT", "https://lab.example/api/documents/42"),
			Descriptor: bolataxonomy.Descriptor{IdentifierLocation: bolataxonomy.LocationPath},
		},
		{
			Finding: taxonomyFinding("BOLA: bob modified alice's document again",
				"object_write", "PATCH", "https://lab.example/api/documents/43"),
			Descriptor: bolataxonomy.Descriptor{IdentifierLocation: bolataxonomy.LocationBody},
		},
		{
			Finding: taxonomyFinding("BFLA: bob reached the admin export",
				"function_level", "GET", "https://lab.example/api/admin/export"),
			// No descriptor at all: vertical needs no location.
			Descriptor: bolataxonomy.Descriptor{},
		},
		{
			Finding: taxonomyFinding("BOLA: bob accessed alice's node",
				"object_read", "POST", "https://lab.example/graphql"),
			Descriptor: bolataxonomy.Descriptor{
				IdentifierLocation: bolataxonomy.LocationGraphQLGlobalID,
				ActionKind:         bolataxonomy.ActionRead,
			},
		},
	}
}

func TestTaxonomySectionMixedFamilies(t *testing.T) {
	out := RenderTaxonomySection(mixedTaxonomyInputs())
	for _, want := range []string{
		"## Finding taxonomy (shape of the broken check)",
		"- Confirmed findings classified: 5 of 5 confirmed supplied (0 unclassified)",
		// Fixed bolataxonomy reporting order, nonzero only.
		"(vertical-function) | 1 | 20.0% |",
		"(graphql-global-id) | 1 | 20.0% |",
		"(action-level) | 2 | 40.0% |",
		"(direct-object) | 1 | 20.0% |",
		// Per-finding family + fix, input order.
		"| 1 | BOLA: bob accessed alice's document | Direct object — another identity's object reached by naming its ID (direct-object) | Authorise the named object",
		"| 2 | BOLA: bob modified alice's document | Action on another identity's object — a state-changing action was not re-checked (action-level) | Re-check ownership",
		"| 4 | BFLA: bob reached the admin export | Privileged function — lower-privilege identity reached a higher-privilege function (vertical-function) | Enforce the function's required privilege",
		"| 5 | BOLA: bob accessed alice's node | GraphQL global ID — object reached through its global identifier (graphql-global-id) | Authorise inside the node/global-ID resolver",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("section missing %q\n---\n%s", want, out)
		}
	}
	// Zero-count families are omitted, and the query-string
	// secret from the accessed URL never reaches the section.
	for _, unwanted := range []string{"(batch-element)", "(nested-object)", "secret"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("section must not contain %q\n---\n%s", unwanted, out)
		}
	}
	// Family table order is the fixed reporting order.
	order := []string{"(vertical-function)", "(graphql-global-id)", "(action-level)", "(direct-object)"}
	prev := -1
	for _, fam := range order {
		idx := strings.Index(out, fam+" |")
		if idx <= prev {
			t.Errorf("family %q out of reporting order\n---\n%s", fam, out)
		}
		prev = idx
	}
}

func TestTaxonomySectionEmpty(t *testing.T) {
	for _, inputs := range [][]TaxonomyFindingInput{nil, {}} {
		out := RenderTaxonomySection(inputs)
		if !strings.Contains(out, "No confirmed findings were supplied") ||
			!strings.Contains(out, "not a clean bill of health") {
			t.Errorf("empty section must say so honestly:\n%s", out)
		}
		if strings.Contains(out, "| Family |") || strings.Contains(out, "NaN") {
			t.Errorf("empty section must render no table:\n%s", out)
		}
	}
}

func TestTaxonomySectionSharedByDesignDowngradedVisibly(t *testing.T) {
	inputs := []TaxonomyFindingInput{
		{
			Finding: taxonomyFinding("BOLA: bob accessed alice's document",
				"object_read", "GET", "https://lab.example/api/documents/42"),
			Descriptor: bolataxonomy.Descriptor{IdentifierLocation: bolataxonomy.LocationPath},
		},
		{
			Finding: taxonomyFinding("Shared workspace document read by bob",
				"object_read", "GET", "https://lab.example/api/documents/99"),
			Descriptor: bolataxonomy.Descriptor{
				IdentifierLocation: bolataxonomy.LocationPath,
				SharedByDesign:     true,
			},
		},
	}
	out := RenderTaxonomySection(inputs)
	for _, want := range []string{
		"- Confirmed findings classified: 1 of 2 confirmed supplied (1 unclassified)",
		"- Shared by design, downgraded (intended sharing, not counted in any family): 1",
		"(direct-object) | 1 | 50.0% |",
		"(unclassified) | 1 | 50.0% |",
		"| 2 | Shared workspace document read by bob | Unclassified — shape not established (unclassified) — **DOWNGRADED (shared by design)** |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("section missing %q\n---\n%s", want, out)
		}
	}
	// The downgraded row must not inflate the family count:
	// exactly one direct-object in the counts table.
	if strings.Contains(out, "(direct-object) | 2 |") {
		t.Errorf("shared-by-design finding inflated a family count:\n%s", out)
	}
}

func TestTaxonomySectionDeterministicAndInputsUnmutated(t *testing.T) {
	inputs := mixedTaxonomyInputs()
	before := mixedTaxonomyInputs()
	first := RenderTaxonomySection(inputs)
	for i := 0; i < 5; i++ {
		if got := RenderTaxonomySection(inputs); got != first {
			t.Fatalf("render %d differs:\n%s\n---\n%s", i, got, first)
		}
	}
	for i := range inputs {
		if !reflect.DeepEqual(inputs[i], before[i]) {
			t.Errorf("input %d mutated: %+v -> %+v", i, before[i], inputs[i])
		}
	}
}

func TestTaxonomySectionUnclassifiedReasonAndEscaping(t *testing.T) {
	// No identifier location supplied and not vertical: the
	// location is never guessed, so the row is unclassified
	// with the reason shown. A pipe in the title cannot
	// break the table.
	inputs := []TaxonomyFindingInput{{
		Finding: taxonomyFinding("BOLA: bob accessed alice's doc | injected",
			"object_read", "GET", "https://lab.example/api/documents/42"),
		Descriptor: bolataxonomy.Descriptor{},
	}}
	out := RenderTaxonomySection(inputs)
	for _, want := range []string{
		"- Confirmed findings classified: 0 of 1 confirmed supplied (1 unclassified)",
		"(unclassified) | 1 | 100.0% |",
		`doc \| injected`,
		"(unclassified) (unclassified: identifier location is empty)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("section missing %q\n---\n%s", want, out)
		}
	}
}

func TestCompleteTaxonomyDescriptorFillsOnlyProvenFields(t *testing.T) {
	f := taxonomyFinding("BOLA: bob deleted alice's document",
		"object_delete", "DELETE", "https://lab.example/api/documents/42?x=1")
	got := CompleteTaxonomyDescriptor(f, bolataxonomy.Descriptor{})
	want := bolataxonomy.Descriptor{
		Method:             "DELETE",
		Path:               "/api/documents/42",
		ActionKind:         bolataxonomy.ActionDelete,
		PrivilegeDirection: bolataxonomy.DirectionHorizontal,
	}
	if got != want {
		t.Errorf("completed descriptor = %+v, want %+v", got, want)
	}
	// Supplied fields win; location/shared pass through.
	supplied := bolataxonomy.Descriptor{
		Method: "POST", Path: "node", IdentifierLocation: bolataxonomy.LocationNested,
		ActionKind: bolataxonomy.ActionCustomAction, SharedByDesign: true,
	}
	got = CompleteTaxonomyDescriptor(f, supplied)
	supplied.PrivilegeDirection = bolataxonomy.DirectionHorizontal
	if got != supplied {
		t.Errorf("supplied descriptor altered: got %+v, want %+v", got, supplied)
	}
}
