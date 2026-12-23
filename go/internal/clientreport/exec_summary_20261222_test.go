package clientreport

// Wave 1D (2026-12-22): executive-summary "still open"
// honesty line, human class labels, HTML row headers.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

func TestExecSummaryStillOpenCountsTriageNotFindings(t *testing.T) {
	refused := bolaPack()
	refused.Canary.MarkerSHA256 = hashC
	refused.Finding.Title = "BOLA: bob accessed alice's other object"
	refused.Oracle.Verdict = proofcontract.VerdictRefused
	r, err := Build(Input{
		Packs: []proofcontract.Pack{bolaPack(), refused},
		Matrix: []matrixreport.Row{
			{Name: "a", Method: "GET", Verdict: "CONFIRMED", Reportable: true, CleanupVerified: true},
			{Name: "b", Method: "GET", Verdict: "CONFIRMED", Reportable: true, CleanupVerified: true},
			{Name: "c", Method: "DELETE", Verdict: "CONFIRMED", Candidate: true, CleanupVerified: true},
			{Name: "d", Method: "GET", Verdict: "INCONCLUSIVE", CleanupVerified: true},
			{Name: "e", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 {
		t.Fatalf("findings=%d, want 1 (triage never promoted)", len(r.Findings))
	}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		for _, want := range []string{
			"Still open (not findings):",
			"1 reportable matrix row(s) with no evidence pack",
			"1 candidate check(s)",
			"1 inconclusive check(s)",
			"1 non-confirmed pack(s) excluded from findings",
			"not closed by fixing the confirmed",
			"Object read — BOLA (object_read)",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
	}
}

func TestExecSummaryCoverageNoteWithoutMatrix(t *testing.T) {
	r, err := Build(Input{Packs: []proofcontract.Pack{bolaPack(), bflaPack()}})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		for _, want := range []string{
			"Coverage note: no authorization matrix was supplied",
			"not evidence they are safe",
			"Function-level — BFLA (function_level)",
			"Object read — BOLA (object_read)",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
		if strings.Contains(out, "Still open (not findings): none") {
			t.Errorf("%s claimed nothing open without a matrix", name)
		}
	}
}

func TestExecSummaryStillOpenNoneWithCleanMatrix(t *testing.T) {
	r, err := Build(Input{
		Packs: []proofcontract.Pack{bolaPack()},
		Matrix: []matrixreport.Row{
			{Name: "a", Method: "GET", Verdict: "CONFIRMED", Reportable: true, CleanupVerified: true},
			{Name: "b", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := Markdown(r)
	if !strings.Contains(out, "Still open (not findings): none in the 2 supplied matrix check(s)") ||
		!strings.Contains(out, "surface not exercised was not tested") {
		t.Errorf("clean-matrix still-open line wrong:\n%s", out)
	}
}

func TestHTMLRowHeadersAndHumanClassLabels(t *testing.T) {
	r, err := Build(Input{
		Packs:  []proofcontract.Pack{bolaPack(), bflaPack()},
		Matrix: matrixRows(),
	})
	if err != nil {
		t.Fatal(err)
	}
	out := HTML(r)
	for _, want := range []string{
		`<th scope="row">critical</th>`,
		`<th scope="row">Function-level — BFLA (function_level)</th>`,
		`<th scope="row">F1</th>`,
		`<th scope="row">vehicle-read</th>`,
		"Class: Object read — BOLA (object_read)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("html missing %q", want)
		}
	}
	// No bare machine-code class cell remains in tables.
	if strings.Contains(out, "<td>object_read</td>") ||
		strings.Contains(out, "<td>function_level</td>") {
		t.Errorf("html still renders bare class codes:\n%s", out)
	}
}
