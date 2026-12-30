package secondpath

import (
	"strings"
	"testing"
)

// Review 2026-12-26: whsec_/xoxe- secret shapes missing,
// comma label printed, math-bold identity/method/route
// spellings split, hand-built Family claimed unchecked
// for an unknown verdict and checked with no paths.

func TestReviewLabelAndSecretShapes(t *testing.T) {
	for _, label := range []string{"whsec_abc123def456", "xoxe-abc123", "alice,bob", "alice@localhost"} {
		if got := normalizeLabel(label); strings.Contains(got, "whsec_") ||
			strings.Contains(got, "xoxe-") || got == "alice,bob" || got == "alice@localhost" {
			t.Errorf("normalizeLabel(%q) = %q, want redacted", label, got)
		}
	}
	if got := normalizeLabel("𝐚𝐥𝐢𝐜𝐞"); got != "alice" {
		t.Errorf("math twin label = %q, want alice", got)
	}
	if got := normalizeLabel("alice"); got != "alice" {
		t.Errorf("plain label = %q", got)
	}
	if !isSecretShapedValue("whsec_abc123def456") || !isSecretShapedValue("xoxe-abc123") {
		t.Errorf("secret shapes missed")
	}
	if isSecretShapedValue("42") {
		t.Errorf("numeric ID judged secret")
	}
}

func TestReviewMathMethodRoute(t *testing.T) {
	if got := normalizeMethod("𝐆𝐄𝐓"); got != "GET" {
		t.Errorf("math method = %q, want GET", got)
	}
	if got := foldRouteWord("𝐝ocuments"); got != "documents" {
		t.Errorf("math route word = %q, want documents", got)
	}
}

func TestReviewHandBuiltFamilyDetail(t *testing.T) {
	d := Family{ObjectID: "42", Primary: "GET /documents/{id}", Verdict: "bogus"}.Detail()
	if strings.Contains(d, "never showed") {
		t.Errorf("unknown verdict claims unchecked: %s", d)
	}
	d = Family{ObjectID: "42", Primary: "GET /documents/{id}", Verdict: VerdictChecked}.Detail()
	if strings.Contains(d, "every second path showed") {
		t.Errorf("checked with no paths claims: %s", d)
	}
	// Positive controls.
	d = Family{ObjectID: "42", Primary: "GET /documents/{id}", Verdict: VerdictUnchecked,
		Paths: []SecondPath{{Template: "GET /export/{id}", Kind: KindExport}}}.Detail()
	if !strings.Contains(d, "never showed") {
		t.Errorf("genuine unchecked Detail lost: %s", d)
	}
	d = Family{ObjectID: "42", Primary: "GET /documents/{id}", Verdict: VerdictChecked,
		Paths: []SecondPath{{Template: "GET /export/{id}", Kind: KindExport, CheckEvidence: true}}}.Detail()
	if !strings.Contains(d, "every second path showed") {
		t.Errorf("genuine checked Detail lost: %s", d)
	}
}
