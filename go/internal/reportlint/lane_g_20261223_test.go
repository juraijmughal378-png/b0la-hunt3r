package reportlint

// Lane G adversarial review 2026-12-23 regression tests.

import "testing"

// A negative severity claim cancelled a positive one in the
// canonical aggregate and the summary passed.
func TestLaneGNegativeSeverityClaim(t *testing.T) {
	doc := cleanDoc()
	doc.Summary.BySeverity = map[string]int{"high": 2, "HIGH": -1}
	if r := Lint(doc); r.Pass() || !r.HasCode(CodeCountsMismatch) {
		t.Fatalf("negative cancelling claim passed: %v", codes(r))
	}
}

// Empty finding title / class shipped clean.
func TestLaneGMissingTitleAndClass(t *testing.T) {
	doc := cleanDoc()
	doc.Findings[0].Title = ""
	if r := Lint(doc); r.Pass() || !r.HasCode(CodeMissingFindingTitle) {
		t.Fatalf("confirmed finding without title passed: %v", codes(r))
	}
	doc = cleanDoc()
	doc.Findings[0].Verdict = "NOT_CONFIRMED"
	doc.Summary.ConfirmedFindings = intp(0)
	doc.Findings[0].Title = ""
	r := Lint(doc)
	if !r.Pass() || !r.HasCode(CodeMissingFindingTitle) {
		t.Fatalf("non-confirmed missing title should warn only: %v", codes(r))
	}
	doc = cleanDoc()
	doc.Findings[0].Class = ""
	if r := Lint(doc); !r.HasCode(CodeMissingFindingClass) {
		t.Fatalf("confirmed finding without class not flagged: %v", codes(r))
	}
}

// "n/a" as the sole evidence reference is no evidence.
func TestLaneGPlaceholderEvidenceRefs(t *testing.T) {
	for _, ref := range []string{"n/a", "N/A", "none", "-", "pending", "not available"} {
		doc := cleanDoc()
		doc.Findings[0].EvidenceRefs = []string{ref}
		if r := Lint(doc); r.Pass() || !r.HasCode(CodeMissingEvidenceRefs) {
			t.Errorf("sole ref %q passed: %v", ref, codes(r))
		}
	}
	doc := cleanDoc()
	doc.Findings[0].EvidenceRefs = []string{"n/a", "evidence/F-001/pack.json"}
	if r := Lint(doc); !r.Pass() {
		t.Errorf("real ref alongside n/a must pass: %v", codes(r))
	}
}

// Angle-bracket placeholders shipped clean; a bare <id>
// path parameter is not a placeholder.
func TestLaneGAnglePlaceholder(t *testing.T) {
	doc := cleanDoc()
	doc.Findings[0].Description = "Prepared for <client name> by <your company>."
	if r := Lint(doc); r.Pass() || !r.HasCode(CodePlaceholderText) {
		t.Fatalf("angle placeholder passed: %v", codes(r))
	}
	doc = cleanDoc()
	doc.Findings[0].Endpoint = "/api/orders/<id>"
	if r := Lint(doc); r.HasCode(CodePlaceholderText) {
		t.Fatalf("<id> path parameter false-positive: %v", codes(r))
	}
}

// Content-free fix text passed the length-only weak check.
func TestLaneGWeakFixContentFree(t *testing.T) {
	for _, fix := range []string{
		"aaaaaaaaaaaaaaaaaaaa",
		"fixfixfixfixfixfixfixfix",
		"a b a b a b a b a b a b",
	} {
		doc := cleanDoc()
		doc.Findings[0].FixRecommendation = fix
		if r := Lint(doc); !r.HasCode(CodeWeakFix) {
			t.Errorf("content-free fix %q not flagged weak: %v", fix, codes(r))
		}
	}
}

// Malformed endpoint: error when CONFIRMED, warning otherwise.
func TestLaneGMalformedEndpointSeverity(t *testing.T) {
	doc := cleanDoc()
	doc.Findings[0].Endpoint = "not a url"
	if r := Lint(doc); r.Pass() || !r.HasCode(CodeMalformedEndpoint) {
		t.Fatalf("confirmed malformed endpoint passed: %v", codes(r))
	}
	doc.Findings[0].Verdict = "CANDIDATE"
	doc.Summary.ConfirmedFindings = intp(0)
	if r := Lint(doc); !r.Pass() || !r.HasCode(CodeMalformedEndpoint) {
		t.Fatalf("candidate malformed endpoint should warn only: %v", codes(r))
	}
}

// Pin: shared-by-design CONFIRMED with an analyst downgrade
// note is the documented justification path and passes;
// without the note it errors (existing rule).
func TestLaneGSharedByDesignNotePin(t *testing.T) {
	doc := cleanDoc()
	doc.Findings[0].SharedByDesign = true
	doc.Findings[0].AnalystDowngradeNote = "intended workspace sharing; severity already downgraded"
	if r := Lint(doc); !r.Pass() {
		t.Fatalf("shared+note must pass: %v", codes(r))
	}
	doc.Findings[0].AnalystDowngradeNote = ""
	if r := Lint(doc); r.Pass() || !r.HasCode(CodeSharedByDesign) {
		t.Fatalf("shared without note passed: %v", codes(r))
	}
}
