package clientreport

// Lane G adversarial review 2026-12-23 regression tests.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Provider secret shapes reportlint flags shipped verbatim
// through scrub (stripe/gitlab/npm/google/ASIA/xapp/
// sendgrid/twilio/webhooks).
func TestLaneGScrubProviderShapes(t *testing.T) {
	shapes := map[string]string{
		"stripe":    "rk_" + "live_" + strings.Repeat("aB3x", 6),
		"stripe_sk": "sk_" + "test_" + strings.Repeat("aB3x", 6),
		"gitlab":    "gl" + "pat-" + strings.Repeat("aB3x-_", 5),
		"npm":       "np" + "m_" + strings.Repeat("aB3x", 8),
		"google":    "AI" + "za" + strings.Repeat("aB3x-_", 6),
		"asia":      "AS" + "IA" + strings.Repeat("B2", 8),
		"xapp":      "xap" + "p-1-" + strings.Repeat("aB3x-", 6),
		"sendgrid":  "SG" + "." + strings.Repeat("aB3x-_", 4) + "." + strings.Repeat("cD4y-_", 7),
		"twilio":    "SK" + strings.Repeat("a1b2c3d4", 4),
		"slackhook": "https://hooks.slack.com/services/" + strings.Repeat("A1/", 10),
		"discord":   "https://discord.com/api/webhooks/" + strings.Repeat("1", 18) + "/" + strings.Repeat("aB3x-_", 6),
	}
	for name, shape := range shapes {
		if out := scrub("note " + shape + " end"); strings.Contains(out, shape) {
			t.Errorf("%s shape survived scrub: %q", name, out)
		}
	}
	// Publishable stripe keys are public by design.
	pub := "pk_" + "live_" + strings.Repeat("aB3x", 6)
	if out := scrub("note " + pub); !strings.Contains(out, pub) {
		t.Errorf("publishable key over-redacted: %q", out)
	}
}

// Proof/Write sections and GeneratedAt were neither scrubbed
// nor copied: secrets shipped in the stored Report and the
// Report aliased the caller's pointers.
func TestLaneGSanitizeProofWriteGeneratedAt(t *testing.T) {
	secret := "rk_" + "live_" + strings.Repeat("aB3x", 6)
	p := bolaPack()
	p.Proof = &proofcontract.Proof{Kind: "private_value",
		Field: "note " + secret, ValueSHA256: hashA}
	p.Safety.WritesExcluded = false
	p.Safety.Methods = []string{"GET", "DELETE"}
	p.Write = &proofcontract.Write{Method: "DELETE",
		PreStateSHA256: hashB, PostStateSHA256: hashC,
		PreStatus: 200, PostStatus: 404, CleanupVerified: true,
		CleanupDetail: "captured " + secret}
	r, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err != nil {
		t.Fatal(err)
	}
	got := r.Findings[0].Pack
	if strings.Contains(got.Proof.Field, secret) ||
		strings.Contains(got.Write.CleanupDetail, secret) {
		t.Errorf("secret survived in stored pack: field=%q cleanup=%q",
			got.Proof.Field, got.Write.CleanupDetail)
	}
	if got.Proof == p.Proof || got.Write == p.Write {
		t.Error("Report aliases caller Proof/Write pointers")
	}
	p.Proof.Field = "mutated after build"
	if strings.Contains(r.Findings[0].Pack.Proof.Field, "mutated") {
		t.Error("caller mutation rewrote built report")
	}
	if md, html := Markdown(r), HTML(r); strings.Contains(md, secret) ||
		strings.Contains(html, secret) {
		t.Error("secret reached a rendered deliverable")
	}
}

// A secret in generated_at must not be echoed by the
// validation error.
func TestLaneGGeneratedAtSecretNotEchoed(t *testing.T) {
	p := bolaPack()
	p.GeneratedAt = "Bearer " + "tok3n." + strings.Repeat("aB3.", 5)
	_, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err == nil {
		t.Fatal("invalid generated_at accepted")
	}
	if strings.Contains(err.Error(), "tok3n") {
		t.Fatalf("validation error echoed the secret: %v", err)
	}
}

// Excluded packs were exercised: scope must not claim no
// hosts/methods/writes, while counts stay confirmed-only.
func TestLaneGExcludedPackScope(t *testing.T) {
	p := bolaPack()
	p.Oracle.Verdict = proofcontract.VerdictRefused
	p.Safety.WritesExcluded = false
	r, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 0 || len(r.Excluded) != 1 {
		t.Fatalf("findings=%d excluded=%d", len(r.Findings), len(r.Excluded))
	}
	if len(r.Hosts) == 0 || len(r.Methods) == 0 || !r.WritesUsed || r.Owner != "alice" {
		t.Errorf("excluded scope understated: hosts=%v methods=%v writes=%v owner=%q",
			r.Hosts, r.Methods, r.WritesUsed, r.Owner)
	}
}

// Unrecognised severities (hand-built Report) must appear in
// the severity table so rows sum to the confirmed count.
func TestLaneGUnrecognisedSeverityRow(t *testing.T) {
	r := Report{Findings: []Finding{{Pack: bolaPack(), Class: "object_read"}}}
	r.Findings[0].Pack.Finding.Severity = "severe"
	if md := Markdown(r); !strings.Contains(md, "| unrecognised | 1 |") {
		t.Errorf("markdown severity table omits unrecognised row:\n%s", md)
	}
	if html := HTML(r); !strings.Contains(html, "unrecognised") {
		t.Error("html severity table omits unrecognised row")
	}
}

// Pin: same pack supplied confirmed and refused is one
// finding plus one triage exclusion, never two findings.
func TestLaneGSamePackTwoVerdictsPin(t *testing.T) {
	a := bolaPack()
	b := bolaPack()
	b.Oracle.Verdict = proofcontract.VerdictRefused
	r, err := Build(Input{Packs: []proofcontract.Pack{a, b}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || len(r.Excluded) != 1 {
		t.Fatalf("findings=%d excluded=%d, want 1/1", len(r.Findings), len(r.Excluded))
	}
}
