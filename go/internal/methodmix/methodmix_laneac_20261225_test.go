package methodmix

import (
	"strings"
	"testing"
)

// Lane AC 2026-12-25: Detail sentences must match the method
// evidence in the entry, not only the verdict label.
func TestLaneACDetailEvidenceGuards(t *testing.T) {
	unusualOpen := []MethodStat{{Method: "HEAD", Hits: 1, Successes: 1, Unusual: true}}
	// Asymmetry claimed with no standard-method refusal.
	d := Entry{Template: "/api/p", Methods: unusualOpen, Verdict: VerdictAsymmetry}.Detail()
	if strings.Contains(d, "refused a standard method") {
		t.Fatalf("asymmetry Detail asserted without refusal evidence: %q", d)
	}
	// Open claimed while a standard refusal is recorded.
	d = Entry{Template: "/api/p", Verdict: VerdictOpen, Methods: append(
		[]MethodStat{{Method: "GET", Hits: 1, Refusals: 1}}, unusualOpen...)}.Detail()
	if strings.Contains(d, "no standard-method refusal recorded") {
		t.Fatalf("open Detail denied recorded refusal: %q", d)
	}
	// Refused claimed while an unusual method succeeded.
	d = Entry{Template: "/api/p", Methods: unusualOpen, Verdict: VerdictRefused}.Detail()
	if strings.Contains(d, "none succeeded") {
		t.Fatalf("refused Detail denied recorded success: %q", d)
	}
}
