package reportlint

// Review 2026-12-28b (wave AF): two parity holes.
// (1) Pass() was taught on 2026-12-26 that a disguised
// "error" severity (ZWSP/fullwidth) is an error, but the
// SARIF export still mapped it to "warning" — the same
// hand-built Result that fails Pass shipped to code
// scanning as a non-blocking warning, rule default and
// properties included.
// (2) Cleanup-unverified and integrity-label checks sat
// inside the CONFIRMED block, so a CANDIDATE delete with
// cleanup not verified and a "signature verified" label
// passed clean, although the field contracts state both
// unconditionally: an unrestored test object and a
// verified-authenticity claim are false/unsafe whatever
// the verdict.

import "testing"

func TestReview20261228bSARIFDisguisedErrorStaysError(t *testing.T) {
	for _, sev := range []IssueSeverity{
		"error\u200b", " ｅｒｒｏｒ ", "ERROR", SeverityError,
	} {
		log := IssuesToSARIF([]Issue{{
			Severity: sev, Code: "missing_fix_recommendation",
			FindingID: "F-001", Message: "no fix",
		}})
		run := log.Runs[0]
		if got := run.Results[0].Level; got != "error" {
			t.Errorf("severity %q: SARIF level = %q, want error", sev, got)
		}
		if got := run.Tool.Driver.Rules[0].DefaultConfiguration.Level; got != "error" {
			t.Errorf("severity %q: SARIF rule default level = %q, want error", sev, got)
		}
		if got := run.Results[0].Properties["severity"]; got != "error" {
			t.Errorf("severity %q: SARIF severity property = %v, want error", sev, got)
		}
	}
	// Positive control: a warning stays a warning.
	log := IssuesToSARIF([]Issue{{
		Severity: SeverityWarning, Code: "missing_taxonomy_family",
		FindingID: "F-001", Message: "no family",
	}})
	if got := log.Runs[0].Results[0].Level; got != "warning" {
		t.Errorf("warning SARIF level = %q, want warning", got)
	}
}

func TestReview20261228bCleanupAndIntegrityGateAnyVerdict(t *testing.T) {
	no := false
	label := "Pack integrity: signature verified; authenticity verified."
	for _, verdict := range []string{"CANDIDATE", "NOT_CONFIRMED", "INCONCLUSIVE"} {
		f := cleanFinding()
		f.Verdict = verdict
		f.Class = "object_delete"
		f.FixRecommendation = "Scope the delete by owner and return 404 for non-owned objects."
		f.CleanupVerified = &no
		f.IntegrityLabel = &label
		res := Lint(Document{Title: "R", Findings: []Finding{f}})
		if res.Pass() || !res.HasCode(CodeAuthenticityOverclaim) {
			t.Errorf("%s: verified-signature label pass=%v issues=%+v", verdict, res.Pass(), res.Issues)
		}
		if !res.HasCode(CodeCleanupNotVerified) {
			t.Errorf("%s: cleanup-unverified delete not flagged: %+v", verdict, res.Issues)
		}
	}
	// Positive control: honest label + verified cleanup on
	// a candidate is clean.
	yes := true
	honest := "Pack integrity: signature file present but NOT verified."
	f := cleanFinding()
	f.Verdict = "CANDIDATE"
	f.CleanupVerified = &yes
	f.IntegrityLabel = &honest
	if res := Lint(Document{Title: "R", Findings: []Finding{f}}); !res.Pass() || len(res.Issues) != 0 {
		t.Errorf("honest candidate flagged: %+v", res.Issues)
	}
}
