package reportlint

// Wave3 lane C adversarial (2026-12-31): a downgrading
// Action ("read" beside object_delete) bypassed the
// severity-consistency warning, and a taxonomy family
// contradicting the finding class shipped clean.

import "testing"

func wave3Finding() Finding {
	return Finding{
		ID: "F1", Title: "Cross-identity access",
		Class: "object_delete", Verdict: "CONFIRMED",
		Rule: "canary_marker_match", Severity: "info",
		Endpoint:         "DELETE /api/notes/{id}",
		OwnerIdentity:    "alice",
		AttackerIdentity: "bob",
		CanaryProof:      true, SecondCleanRun: true,
		UnauthenticatedCtrl: true,
		EvidenceRefs:        []string{"packs/f1"},
		FixRecommendation:   "Enforce object-level authorization in the data layer on every request, scoped by the verified session owner.",
		TaxonomyFamily:      "OWASP API1:2023 BOLA",
	}
}

func TestWave3LaneCActionCannotDowngradeClass(t *testing.T) {
	f := wave3Finding()
	f.Action = "read" // downgrade attempt beside object_delete
	res := Lint(Document{Title: "Report", Findings: []Finding{f}})
	if !res.HasCode(CodeSeverityInconsistent) {
		t.Fatalf("delete-as-read info finding not flagged: %+v", res.Issues)
	}
	// Upward refinement still works: read class, delete action.
	f = wave3Finding()
	f.Class, f.Action = "object_read", "delete"
	res = Lint(Document{Title: "Report", Findings: []Finding{f}})
	if !res.HasCode(CodeSeverityInconsistent) {
		t.Fatalf("read-class delete-action info finding not flagged: %+v", res.Issues)
	}
}

func TestWave3LaneCTaxonomyFamilyMismatch(t *testing.T) {
	f := wave3Finding()
	f.Severity = "high"
	f.Class = "function_level"
	f.TaxonomyFamily = "OWASP API1:2023 BOLA"
	res := Lint(Document{Title: "Report", Findings: []Finding{f}})
	if !res.HasCode(CodeTaxonomyFamilyMismatch) {
		t.Fatalf("function_level under API1 not flagged: %+v", res.Issues)
	}
	f = wave3Finding()
	f.Severity = "high"
	f.TaxonomyFamily = "OWASP API5:2023 BFLA"
	res = Lint(Document{Title: "Report", Findings: []Finding{f}})
	if !res.HasCode(CodeTaxonomyFamilyMismatch) {
		t.Fatalf("object_delete under API5 not flagged: %+v", res.Issues)
	}
	// Matching and legacy families stay clean of this code.
	for _, fam := range []string{"OWASP API1:2023 BOLA", "direct-object", "OWASP API10:2023"} {
		f = wave3Finding()
		f.Severity = "high"
		f.TaxonomyFamily = fam
		res = Lint(Document{Title: "Report", Findings: []Finding{f}})
		if res.HasCode(CodeTaxonomyFamilyMismatch) {
			t.Errorf("family %q wrongly flagged: %+v", fam, res.Issues)
		}
	}
}
