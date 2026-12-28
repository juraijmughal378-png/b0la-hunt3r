package clientreport

// Lane M 2026-12-24: pack integrity/authenticity
// labelling. clientreport receives packs in memory,
// never pack directories, so it cannot see a
// manifest.json or a signature file. These tests pin
// the honest surface: not-supplied is labelled
// not-supplied, caller-supplied outcomes render as
// caller facts, a present signature is never
// "verified", authenticity is never claimed, and
// generated_at / run_timestamps surface as the
// unsigned attestation they are.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

func timedPack() proofcontract.Pack {
	p := bolaPack()
	p.GeneratedAt = "2026-12-24T09:30:00Z"
	p.Reproduction.RunTimestamps = []string{
		"2026-12-24T09:00:00Z", "2026-12-24T09:20:00Z",
	}
	return p
}

func TestIntegrityNotSuppliedByDefault(t *testing.T) {
	r, err := Build(Input{Packs: []proofcontract.Pack{bolaPack()}})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"md": Markdown(r), "html": HTML(r)} {
		for _, want := range []string{
			"manifest status not supplied to this report",
			"signature status not supplied to this report",
			"pack authenticity is not verified by this report",
			"Evidence packs are unsigned",
			"Pack generated_at (as recorded in the pack): not recorded in the pack",
			"per-run timestamps not recorded in the pack",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
		for _, banned := range []string{
			"signature verified", "authenticity is verified",
			"manifest verified", "a signed pack",
		} {
			if strings.Contains(out, banned) {
				t.Errorf("%s must not claim %q", name, banned)
			}
		}
	}
}

func TestIntegrityCallerSuppliedAndTimestamps(t *testing.T) {
	r, err := Build(Input{
		Packs: []proofcontract.Pack{timedPack()},
		PackIntegrity: []PackIntegrity{{
			Manifest:  ManifestVerified,
			Signature: SignaturePresentUnverified,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r.Findings[0].Integrity.Manifest != ManifestVerified {
		t.Fatalf("integrity not stored: %+v", r.Findings[0].Integrity)
	}
	for name, out := range map[string]string{"md": Markdown(r), "html": HTML(r)} {
		for _, want := range []string{
			"manifest verified by the caller (hash-chain integrity of the pack files only; the manifest is unsigned)",
			"signature file present but NOT verified (no key supplied to this report)",
			"pack authenticity is not verified by this report",
			"Pack generated_at (as recorded in the pack): 2026-12-24T09:30:00Z",
			"per-run timestamps (as recorded in the pack): 2026-12-24T09:00:00Z, 2026-12-24T09:20:00Z",
			"attestation inside an unsigned pack, not independently verified",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
		if strings.Contains(out, "signature verified") {
			t.Errorf("%s claims a verified signature", name)
		}
	}
}

func TestIntegrityAbsentAndInvalidLabels(t *testing.T) {
	absent := integrityLabel(PackIntegrity{Manifest: ManifestAbsent, Signature: SignatureAbsent})
	if !strings.Contains(absent, "no manifest.json supplied with the pack") ||
		!strings.Contains(absent, "no signature file") {
		t.Errorf("absent label: %q", absent)
	}
	invalid := integrityLabel(PackIntegrity{Manifest: ManifestInvalid})
	if !strings.Contains(invalid, "FAILED verification") ||
		!strings.Contains(invalid, "untrusted") {
		t.Errorf("invalid label: %q", invalid)
	}
	// A hand-built Report (zero integrity) renders the
	// not-supplied label, never a verified one.
	if got := integrityLabel(PackIntegrity{}); !strings.Contains(got, "not supplied") {
		t.Errorf("zero label: %q", got)
	}
}

func TestIntegrityInputValidation(t *testing.T) {
	if _, err := Build(Input{
		Packs:         []proofcontract.Pack{bolaPack()},
		PackIntegrity: []PackIntegrity{{}, {}},
	}); err == nil {
		t.Fatal("length mismatch accepted")
	}
	for _, pi := range []PackIntegrity{
		{Manifest: "verified-by-me-trust-me"},
		{Manifest: ManifestConflicting}, // Build-only state
		{Signature: "verified"},         // no such state, by design
		{Signature: SignatureConflicting},
	} {
		if _, err := Build(Input{
			Packs:         []proofcontract.Pack{bolaPack()},
			PackIntegrity: []PackIntegrity{pi},
		}); err == nil {
			t.Fatalf("caller labelling %+v accepted", pi)
		}
	}
}

func TestIntegrityDuplicateMerge(t *testing.T) {
	// Not-supplied yields to a supplied fact.
	r, err := Build(Input{
		Packs: []proofcontract.Pack{bolaPack(), bolaPack()},
		PackIntegrity: []PackIntegrity{
			{},
			{Manifest: ManifestVerified, Signature: SignatureAbsent},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.Duplicates != 1 {
		t.Fatalf("findings=%d dup=%d", len(r.Findings), r.Duplicates)
	}
	if got := r.Findings[0].Integrity; got.Manifest != ManifestVerified || got.Signature != SignatureAbsent {
		t.Fatalf("merged integrity: %+v", got)
	}

	// Disagreement is labelled conflicting, not resolved
	// towards the flattering copy.
	r, err = Build(Input{
		Packs: []proofcontract.Pack{bolaPack(), bolaPack()},
		PackIntegrity: []PackIntegrity{
			{Manifest: ManifestVerified},
			{Manifest: ManifestAbsent},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Wave D 2026-12-28: the conflicting merge demotes
	// the pack to triage in Build too, not only at
	// render time, so the label rides ExcludedIntegrity.
	if len(r.Findings) != 0 || len(r.Excluded) != 1 ||
		r.ExcludedIntegrity[0].Manifest != ManifestConflicting {
		t.Fatalf("conflict not demoted/labelled: findings=%d excluded=%d integrity=%+v",
			len(r.Findings), len(r.Excluded), r.ExcludedIntegrity)
	}
	if md := Markdown(r); !strings.Contains(md, "duplicate copies disagreed on manifest status") {
		t.Fatal("conflict not rendered")
	}
}

func TestIntegrityExcludedPackLabelled(t *testing.T) {
	refused := bolaPack()
	refused.Oracle.Verdict = proofcontract.VerdictRefused
	r, err := Build(Input{
		Packs:         []proofcontract.Pack{refused, refused},
		PackIntegrity: []PackIntegrity{{}, {Manifest: ManifestInvalid}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Excluded) != 1 || len(r.ExcludedIntegrity) != 1 {
		t.Fatalf("excluded=%d integrity=%d", len(r.Excluded), len(r.ExcludedIntegrity))
	}
	if r.ExcludedIntegrity[0].Manifest != ManifestInvalid {
		t.Fatalf("excluded merge: %+v", r.ExcludedIntegrity[0])
	}
	for name, out := range map[string]string{"md": Markdown(r), "html": HTML(r)} {
		if !strings.Contains(out, "FAILED verification") {
			t.Errorf("%s triage missing integrity label", name)
		}
	}
}

func TestRunTimestampsSecretNotEchoedOrAliased(t *testing.T) {
	secret := "Bearer " + "tok3n." + strings.Repeat("aB3.", 5)
	p := timedPack()
	p.Reproduction.RunTimestamps = []string{secret, "2026-12-24T09:20:00Z"}
	_, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err == nil {
		t.Fatal("invalid run timestamp accepted")
	}
	if strings.Contains(err.Error(), "tok3n") {
		t.Fatalf("secret echoed in error: %v", err)
	}
	if p.Reproduction.RunTimestamps[0] != secret {
		t.Fatal("caller pack mutated")
	}
	// Built report must not alias the caller's slice.
	p = timedPack()
	r, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err != nil {
		t.Fatal(err)
	}
	p.Reproduction.RunTimestamps[0] = "2027-01-01T00:00:00Z"
	if got := r.Findings[0].Pack.Reproduction.RunTimestamps[0]; got != "2026-12-24T09:00:00Z" {
		t.Fatalf("report aliases caller slice: %q", got)
	}
}
