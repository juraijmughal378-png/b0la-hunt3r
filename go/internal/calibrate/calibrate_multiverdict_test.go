package calibrate

import "testing"

// One subject can carry several verdicts from one module
// (2026-12-12): scoring must not hard-error, the expected
// verdict matches if present in the set, and unlabelled
// subjects list every verdict.
func TestAnalyzeMultiVerdictSubject(t *testing.T) {
	loud := true
	cases := []Case{
		{ID: "c1", Module: "raceguard", Subject: "POST /claim",
			Expected: ExpectedSignal, ExpectedVerdict: "raceguard_duplicate_success"},
		{ID: "c2", Module: "raceguard", Subject: "POST /other",
			Expected: ExpectedSignal, ExpectedVerdict: "raceguard_duplicate_success"},
	}
	signals := []Signal{
		{Module: "raceguard", Verdict: "raceguard_no_idempotency_guard", Subject: "POST /claim", Loud: &loud},
		{Module: "raceguard", Verdict: "raceguard_duplicate_success", Subject: "POST /claim", Loud: &loud},
		{Module: "raceguard", Verdict: "raceguard_duplicate_success", Subject: "POST /claim", Loud: &loud},
		{Module: "raceguard", Verdict: "raceguard_unguarded_surface", Subject: "POST /other", Loud: &loud},
		{Module: "headerpolicy", Verdict: "hsts_missing", Subject: "GET /home", Loud: &loud},
		{Module: "headerpolicy", Verdict: "frame_protection_missing", Subject: "GET /home", Loud: &loud},
	}
	report, err := Analyze(cases, signals)
	if err != nil {
		t.Fatal(err)
	}
	if report.Overall.TruePositives != 2 || report.DuplicateSignals != 1 {
		t.Fatalf("report=%+v", report.Overall)
	}
	if len(report.VerdictMismatches) != 1 ||
		report.VerdictMismatches[0].CaseID != "c2" {
		t.Fatalf("mismatches=%+v", report.VerdictMismatches)
	}
	if len(report.Unlabelled) != 2 {
		t.Fatalf("unlabelled=%+v", report.Unlabelled)
	}
}
