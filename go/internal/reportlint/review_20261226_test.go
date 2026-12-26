package reportlint

import (
	"strings"
	"testing"
)

// Review 2026-12-26 (Week 4 Oracle): the delivery gate
// must catch what the client report refuses to print —
// downgrade classes shipped CONFIRMED, invisible-only
// identifiers/notes, disguised duplicates and absent
// evidence, generic or negated fix text, raw canary
// markers and newer token shapes, prose counts that
// disagree with the finding list, and a hand-built
// Result whose error severity is disguised.

func TestReview20261226DowngradeClassConfirmed(t *testing.T) {
	for _, class := range []string{
		"cache_leak", "cache\u00a0leak", "ｃａｃｈｅ＿ｌｅａｋ",
		"cache/leak", "field_stripped_read", "field-stripped-read",
	} {
		f := cleanFinding()
		f.Class = class
		res := Lint(Document{Title: "R", Findings: []Finding{f}})
		if res.Pass() || !res.HasCode("non_reportable_class_confirmed") {
			t.Errorf("CONFIRMED %q pass=%v issues=%+v", class, res.Pass(), res.Issues)
		}
		// The same class honestly not confirmed is triage.
		f.Verdict = "NOT_CONFIRMED"
		res = Lint(Document{Title: "R", Findings: []Finding{f}})
		if res.HasCode("non_reportable_class_confirmed") {
			t.Errorf("NOT_CONFIRMED %q flagged: %+v", class, res.Issues)
		}
	}
}

func TestReview20261226InvisibleAndDisguisedFields(t *testing.T) {
	// Invisible-only finding id is no id.
	f := cleanFinding()
	f.ID = "\u200b\u200b"
	if res := Lint(Document{Title: "R", Findings: []Finding{f}}); !res.HasCode(CodeMissingFindingID) {
		t.Errorf("invisible-only id issues=%+v", res.Issues)
	}
	// Invisible-only analyst note does not excuse a
	// shared-by-design CONFIRMED finding.
	f = cleanFinding()
	f.SharedByDesign = true
	f.AnalystDowngradeNote = "\u200b\u200b\u200b"
	if res := Lint(Document{Title: "R", Findings: []Finding{f}}); res.Pass() ||
		!res.HasCode(CodeSharedByDesign) {
		t.Errorf("invisible-only downgrade note pass=%v issues=%+v", res.Pass(), res.Issues)
	}
	// Invisible-only report title is no title.
	doc := cleanDoc()
	doc.Title = "\u200b"
	if res := Lint(doc); !res.HasCode(CodeMissingTitle) {
		t.Errorf("invisible-only title issues=%+v", res.Issues)
	}
	// Fullwidth duplicate id is the same id on the page.
	a, b := cleanFinding(), cleanFinding()
	b.ID = "Ｆ-００１"
	b.Endpoint = "/api/orders/{id}"
	if res := Lint(Document{Title: "R", Findings: []Finding{a, b}}); !res.HasCode(CodeDuplicateFindingID) {
		t.Errorf("fullwidth duplicate id issues=%+v", res.Issues)
	}
	// Disguised absent-evidence references are absent.
	for _, ref := range []string{
		"Ｎ／Ａ", "n\u200ba", "none.", "Not Available", "missing",
		"evidence pending", "\u200b",
	} {
		f = cleanFinding()
		f.EvidenceRefs = []string{ref}
		if res := Lint(Document{Title: "R", Findings: []Finding{f}}); res.Pass() ||
			!res.HasCode(CodeMissingEvidenceRefs) {
			t.Errorf("evidence ref %q pass=%v issues=%+v", ref, res.Pass(), res.Issues)
		}
	}
}

func TestReview20261226FixQualityBypasses(t *testing.T) {
	weak := []struct{ class, fix string }{
		// Ownership word, no action: a wish, not a fix.
		{"object_delete", "The owner should really fix this properly soon please."},
		// Negated fix: tells the client not to fix.
		{"object_read", "Do not add authorization checks; leave owner access as it is for now."},
		{"function_level", "No need to require the admin role; leave the function open to everyone."},
		// Read-scope text on a delete finding.
		{"object_delete", "Scope every read lookup by owner and return 404 on reads."},
	}
	for _, tc := range weak {
		f := cleanFinding()
		f.Class = tc.class
		f.FixRecommendation = tc.fix
		if res := Lint(Document{Title: "R", Findings: []Finding{f}}); !res.HasCode(CodeWeakFix) {
			t.Errorf("class %q fix %q not weak: %+v", tc.class, tc.fix, res.Issues)
		}
	}
	// Positive controls: class-true fixes stay clean.
	strong := []struct{ class, fix string }{
		{"object_delete", "Scope the delete by owner and return 404 for non-owned objects."},
		{"object_read", "Enforce object ownership authorization on every read path."},
		{"function_level", "Require the admin role server-side; deny by default for other roles."},
		{"object_write", "Scope the update by tenant server-side; ignore client owner ids."},
	}
	for _, tc := range strong {
		f := cleanFinding()
		f.Class = tc.class
		f.FixRecommendation = tc.fix
		if res := Lint(Document{Title: "R", Findings: []Finding{f}}); res.HasCode(CodeWeakFix) || !res.Pass() {
			t.Errorf("class %q fix %q flagged: %+v", tc.class, tc.fix, res.Issues)
		}
	}
}

func TestReview20261226SecretShapesAndProseCounts(t *testing.T) {
	secrets := []string{
		"marker b0la-canary-" + strings.Repeat("ab", 16),
		"marker ｂ０ｌａ-canary-" + strings.Repeat("ab", 16),
		"hook whsec_" + strings.Repeat("a1", 12),
		"oauth GOCSPX-" + strings.Repeat("a1", 12),
		"oauth ya29." + strings.Repeat("a1", 12),
		"model hf_" + strings.Repeat("a1", 12),
	}
	for _, s := range secrets {
		doc := cleanDoc()
		doc.Body = s
		if res := Lint(doc); res.Pass() || !res.HasCode(CodeSecretShaped) {
			t.Errorf("secret %q pass=%v issues=%+v", s, res.Pass(), res.Issues)
		}
	}
	// Prose count in the executive summary must agree
	// with the finding list (1 confirmed here).
	doc := cleanDoc()
	doc.ExecutiveSummary = "We confirmed 5 confirmed findings in this assessment."
	if res := Lint(doc); res.Pass() || !res.HasCode(CodeCountsMismatch) {
		t.Errorf("prose count mismatch pass=%v issues=%+v", res.Pass(), res.Issues)
	}
	doc.ExecutiveSummary = "We found 1 confirmed finding in this assessment."
	if res := Lint(doc); !res.Pass() || len(res.Issues) != 0 {
		t.Errorf("agreeing prose count flagged: %+v", res.Issues)
	}
	doc.ExecutiveSummary = "No confirmed findings were identified."
	if res := Lint(doc); res.Pass() || !res.HasCode(CodeCountsMismatch) {
		t.Errorf("prose no-findings claim pass=%v issues=%+v", res.Pass(), res.Issues)
	}
}

func TestReview20261226CountsAndPassDisguises(t *testing.T) {
	// A candidate is not a confirmed finding in the
	// summary claim, and needs no proof elements.
	cand := cleanFinding()
	cand.Verdict = "CANDIDATE"
	cand.CanaryProof, cand.SecondCleanRun, cand.UnauthenticatedCtrl = false, false, false
	cand.EvidenceRefs, cand.FixRecommendation = nil, ""
	doc := Document{Title: "R", Findings: []Finding{cand},
		Summary: SummaryClaim{TotalFindings: intp(1), ConfirmedFindings: intp(1)}}
	if res := Lint(doc); res.Pass() || !res.HasCode(CodeCountsMismatch) {
		t.Errorf("candidate counted confirmed pass=%v issues=%+v", res.Pass(), res.Issues)
	}
	doc.Summary.ConfirmedFindings = intp(0)
	if res := Lint(doc); !res.Pass() {
		t.Errorf("honest candidate flagged: %+v", res.Issues)
	}
	// A hand-built Result with a disguised error severity
	// must not pass.
	res := Result{Issues: []Issue{{Severity: "error\u200b", Code: "x"}}}
	if res.Pass() {
		t.Errorf("disguised error severity passed")
	}
	res = Result{Issues: []Issue{{Severity: " ｅｒｒｏｒ ", Code: "x"}}}
	if res.Pass() {
		t.Errorf("fullwidth error severity passed")
	}
	// Positive control.
	if res := Lint(cleanDoc()); !res.Pass() || len(res.Issues) != 0 {
		t.Errorf("clean doc flagged: %+v", res.Issues)
	}
}

func TestReview20261226CleanupAndIntegrityGate(t *testing.T) {
	// Cleanup-unverified state-changing finding is
	// flagged on the finding; verified is clean; not
	// supplied to the gate (nil) is not invented either way.
	no, yes := false, true
	f := cleanFinding()
	f.Class = "object_delete"
	f.FixRecommendation = "Scope the delete by owner and return 404 for non-owned objects."
	f.CleanupVerified = &no
	res := Lint(Document{Title: "R", Findings: []Finding{f}})
	found := false
	for _, is := range res.Issues {
		if is.Code == "cleanup_not_verified" && is.FindingID == f.ID {
			found = true
		}
	}
	if !found {
		t.Errorf("cleanup-unverified delete not flagged: %+v", res.Issues)
	}
	f.CleanupVerified = &yes
	if res := Lint(Document{Title: "R", Findings: []Finding{f}}); res.HasCode("cleanup_not_verified") {
		t.Errorf("cleanup-verified flagged: %+v", res.Issues)
	}
	// Integrity label: supplied-but-empty warns; a label
	// claiming verified signature/authenticity (however
	// spelled) errors; an honest label is clean.
	empty := "  "
	f = cleanFinding()
	f.IntegrityLabel = &empty
	if res := Lint(Document{Title: "R", Findings: []Finding{f}}); !res.HasCode("missing_integrity_label") {
		t.Errorf("empty integrity label issues=%+v", res.Issues)
	}
	for _, label := range []string{
		"Pack integrity: signature verified; authenticity verified.",
		"Pack integrity: ｓｉｇｎａｔｕｒｅ verified by the tool.",
		"Signed pack, signature\u200b verified against the key.",
	} {
		f.IntegrityLabel = &label
		if res := Lint(Document{Title: "R", Findings: []Finding{f}}); res.Pass() ||
			!res.HasCode("authenticity_overclaim") {
			t.Errorf("label %q pass=%v issues=%+v", label, res.Pass(), res.Issues)
		}
	}
	honest := "Pack integrity: manifest status not supplied; signature file present but NOT verified; pack authenticity is not verified by this report."
	f.IntegrityLabel = &honest
	if res := Lint(Document{Title: "R", Findings: []Finding{f}}); !res.Pass() || len(res.Issues) != 0 {
		t.Errorf("honest integrity label flagged: %+v", res.Issues)
	}
}
