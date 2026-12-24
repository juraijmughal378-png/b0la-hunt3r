package clientreport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bolataxonomy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Wave 3C hardening: classification/downgrade edge cases in
// the taxonomy section.

func TestWave3CPathlessAccessedURLNotFabricated(t *testing.T) {
	// taxonomyPath documents that an unparseable or path-less
	// URL yields "" so the finding classifies unclassified
	// instead of on a fabricated route. A host-only, empty,
	// query-only or unparseable URL must not become "/".
	for _, raw := range []string{
		"", "   ",
		"https://lab.example",
		"https://lab.example?token=secret",
		"https://lab.example#fragment",
		"?token=secret",
		"://not-a-url",
		"https://lab.example/%zz",
	} {
		f := taxonomyFinding("BOLA: bob accessed alice's document",
			"object_read", "GET", raw)
		got := CompleteTaxonomyDescriptor(f, bolataxonomy.Descriptor{
			IdentifierLocation: bolataxonomy.LocationPath,
		})
		if got.Path != "" {
			t.Errorf("URL %q completed path = %q, want \"\" (no fabricated route)",
				raw, got.Path)
		}
		out := RenderTaxonomySection([]TaxonomyFindingInput{{
			Finding:    f,
			Descriptor: bolataxonomy.Descriptor{IdentifierLocation: bolataxonomy.LocationPath},
		}})
		if !strings.Contains(out, "- Confirmed findings classified: 0 of 1 confirmed supplied (1 unclassified)") ||
			!strings.Contains(out, "path/operation is empty") {
			t.Errorf("URL %q must render unclassified with the path reason:\n%s", raw, out)
		}
		if strings.Contains(out, "(direct-object) | 1 |") || strings.Contains(out, "secret") {
			t.Errorf("URL %q classified on a fabricated path or leaked a secret:\n%s", raw, out)
		}
	}
	// A genuine root route is a real path and still classifies.
	f := taxonomyFinding("BOLA: bob accessed the root object",
		"object_read", "GET", "https://lab.example/")
	got := CompleteTaxonomyDescriptor(f, bolataxonomy.Descriptor{
		IdentifierLocation: bolataxonomy.LocationPath,
	})
	if got.Path != "/" {
		t.Errorf("root URL completed path = %q, want %q", got.Path, "/")
	}
}

func TestWave3CSharedPathlessNotDowngradedToInfo(t *testing.T) {
	// Shared-by-design plus a path-less URL: the descriptor is
	// invalid, so it must stay unclassified/unknown and visibly
	// NOT downgraded — never info-downgraded on a fabricated "/".
	inputs := []TaxonomyFindingInput{{
		Finding: taxonomyFinding("Shared document read by bob",
			"object_read", "GET", "https://lab.example"),
		Descriptor: bolataxonomy.Descriptor{
			IdentifierLocation: bolataxonomy.LocationPath,
			SharedByDesign:     true,
		},
	}}
	out := RenderTaxonomySection(inputs)
	if strings.Contains(out, "**DOWNGRADED (shared by design)**") ||
		strings.Contains(out, "Shared by design, downgraded") {
		t.Errorf("invalid shared finding shown as downgraded:\n%s", out)
	}
	if !strings.Contains(out, "not downgraded") {
		t.Errorf("invalid shared finding must state it was not downgraded:\n%s", out)
	}
}

func TestWave3CInvalidSharedVisibleNotDowngraded(t *testing.T) {
	// Shared-by-design with no identifier location (horizontal):
	// invalid beats shared, and the section must say so instead
	// of presenting an ordinary unclassified finding.
	inputs := []TaxonomyFindingInput{{
		Finding: taxonomyFinding("Shared document read by bob",
			"object_read", "GET", "https://lab.example/api/documents/99"),
		Descriptor: bolataxonomy.Descriptor{SharedByDesign: true},
	}}
	out := RenderTaxonomySection(inputs)
	for _, want := range []string{
		"- Confirmed findings classified: 0 of 1 confirmed supplied (1 unclassified)",
		"not downgraded",
		"identifier location is empty",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("section missing %q\n---\n%s", want, out)
		}
	}
	if strings.Contains(out, "**DOWNGRADED (shared by design)**") {
		t.Errorf("invalid shared finding marked downgraded:\n%s", out)
	}
}

func TestWave3CCompleteUsesLaterAccessedExchangeCoherently(t *testing.T) {
	// The first accessed exchange may be a stub (no URL/method);
	// completion must look at later accessed exchanges instead
	// of giving up, and must take method+path from the same
	// exchange — mixing the stub's GET with the real DELETE's
	// path would downgrade an action-level finding to a read.
	f := Finding{
		Class: "access_control",
		Pack: proofcontract.Pack{
			Finding: proofcontract.Finding{Title: "BOLA: bob deleted alice's document", Severity: "high"},
			Oracle:  proofcontract.Oracle{Verdict: proofcontract.VerdictConfirmed},
			Exchanges: []proofcontract.Exchange{
				{Role: proofcontract.RoleOwnerBaseline, Method: "GET", URL: "https://lab.example/api/documents/42"},
				{Role: proofcontract.RoleAccessed, Method: "GET", URL: ""},
				{Role: proofcontract.RoleAccessed, Method: "DELETE", URL: "https://lab.example/api/documents/42"},
			},
		},
	}
	got := CompleteTaxonomyDescriptor(f, bolataxonomy.Descriptor{
		IdentifierLocation: bolataxonomy.LocationPath,
	})
	if got.Method != "DELETE" || got.Path != "/api/documents/42" {
		t.Errorf("completed = method %q path %q, want DELETE /api/documents/42",
			got.Method, got.Path)
	}
	out := RenderTaxonomySection([]TaxonomyFindingInput{{
		Finding:    f,
		Descriptor: bolataxonomy.Descriptor{IdentifierLocation: bolataxonomy.LocationPath},
	}})
	if !strings.Contains(out, "(action-level) | 1 | 100.0% |") {
		t.Errorf("later accessed DELETE must classify action-level:\n%s", out)
	}

	// Supplied path, method only on a later accessed exchange.
	got = CompleteTaxonomyDescriptor(f, bolataxonomy.Descriptor{
		Path: "node", IdentifierLocation: bolataxonomy.LocationGraphQLGlobalID,
	})
	if got.Method != "GET" || got.Path != "node" {
		t.Errorf("supplied-path completion = method %q path %q, want GET node",
			got.Method, got.Path)
	}
}
