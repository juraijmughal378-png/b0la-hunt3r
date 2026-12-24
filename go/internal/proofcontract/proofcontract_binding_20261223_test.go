package proofcontract

import (
	"testing"
)

// Adversarial binding review (2026-12-23): the v2 sections
// were each checked in isolation, but the bindings
// between verdict, rule, proof and write record had
// holes a hand-edited pack could walk through while
// still validating.

// A known non-confirming rule under a confirmed verdict
// inflates a refusal into a finding; a known confirming
// rule under refused/inconclusive buries one. Case and
// padding variants of the rule name must not slip past.
func TestBindingVerdictRuleSides(t *testing.T) {
	for _, rule := range []string{
		"access_refused", "no_private_data", "transport_error",
		"shared_baseline", "systematic_refusal", "cache_leak",
		"state_unchanged", "state_ambiguous", "no_canary_pre_state",
		"proof_value_mismatch", "object_binding_unbound",
		"function_refused", "function_state_ambiguous",
		" Access_Refused ", "STATE_UNCHANGED",
	} {
		pack := validV2Pack()
		pack.Oracle.Rule = rule
		pack.Proof = nil
		pack.Write = nil
		problemsContain(t, pack, "does not confirm a finding")
	}
	for _, rule := range []string{
		"canary_marker_match", "owner_private_value_match",
		"state_deleted_by_other", "state_altered_by_other",
		"function_privileged_proof", "function_state_effect_verified",
		" Canary_Marker_Match ",
	} {
		for _, verdict := range []string{VerdictRefused, VerdictInconclusive} {
			pack := validV2Pack()
			pack.Oracle.Rule = rule
			pack.Oracle.Verdict = verdict
			problemsContain(t, pack, "confirms a finding but")
		}
	}
	// Unknown (prose) rules bind nothing: legacy packs
	// name rules in words and must keep validating on
	// either side of the verdict.
	for _, verdict := range []string{VerdictConfirmed, VerdictRefused, VerdictInconclusive} {
		pack := validPack()
		pack.Oracle.Verdict = verdict
		if result := Validate(pack); !result.Valid {
			t.Fatalf("prose rule with %s verdict rejected: %v", verdict, result.Problems)
		}
	}
	// A non-confirming rule honestly reported stays valid.
	pack := validV2Pack()
	pack.Oracle.Verdict = VerdictRefused
	pack.Oracle.Rule = "access_refused"
	pack.Proof = nil
	pack.Write = nil
	pack.Reproduction = Reproduction{Runs: 1}
	if result := Validate(pack); !result.Valid {
		t.Fatalf("honest refused pack rejected: %v", result.Problems)
	}
}

// Stripping the proof section from a v2 private-value
// pack must not leave the hash to be read as a canary
// marker; case-variant rule spellings claim the same
// proof and are caught the same way. A v1 pack predates
// the label and still validates as before, and a v2
// canary pack needs no section (the legacy slot already
// means canary marker).
func TestBindingPrivateRuleNeedsProofSectionInV2(t *testing.T) {
	for _, rule := range []string{
		"owner_private_value_match", "Owner_Private_Value_Match",
		" owner_private_value_match ",
	} {
		pack := validV2Pack()
		pack.Oracle.Rule = rule
		pack.Proof = nil
		problemsContain(t, pack, "no proof section")
	}
	// Case-variant rule beside a canary-labelled proof is
	// the same mislabel as the exact spelling.
	pack := validV2Pack()
	pack.Oracle.Rule = "OWNER_PRIVATE_VALUE_MATCH"
	pack.Proof.Kind = ProofKindCanaryMarker
	pack.Proof.Field = ""
	problemsContain(t, pack, "want private_value")

	pack = validV2Pack()
	pack.SchemaVersion = LegacySchemaVersion
	pack.GeneratedAt = ""
	pack.Proof = nil
	pack.Write = nil
	if result := Validate(pack); !result.Valid {
		t.Fatalf("legacy v1 private-rule pack must validate as before: %v", result.Problems)
	}
	pack = validV2Pack()
	pack.Oracle.Rule = "canary_marker_match"
	pack.Proof = nil
	if result := Validate(pack); !result.Valid {
		t.Fatalf("v2 canary pack without proof section rejected: %v", result.Problems)
	}
}

// proof.field is a canonical name, not free text: padding
// creates a second spelling of the same field and
// control characters ride into downstream reports.
func TestBindingProofFieldCanonical(t *testing.T) {
	for _, field := range []string{" email", "email ", "email\n", "em\tail", "email\x7f"} {
		pack := validV2Pack()
		pack.Proof.Field = field
		result := Validate(pack)
		if result.Valid {
			t.Fatalf("proof.field %q accepted", field)
		}
	}
	pack := validV2Pack()
	pack.Proof.Field = "profile.email"
	if result := Validate(pack); !result.Valid {
		t.Fatalf("dotted field name rejected: %v", result.Problems)
	}
}

// A write record whose owner pre/post state are identical
// refutes a state_deleted/state_altered claim shipped
// beside it. The same record under an honest
// non-confirming verdict, or with a real state change,
// stays valid.
func TestBindingWriteIdenticalStateRefutesStateRule(t *testing.T) {
	for _, rule := range []string{"state_deleted_by_other", "State_Altered_By_Other"} {
		pack := validV2Pack()
		pack.Oracle.Rule = rule
		pack.Proof = &Proof{Kind: ProofKindStateChange, ValueSHA256: pack.Canary.MarkerSHA256}
		pack.Write.PostStateSHA256 = pack.Write.PreStateSHA256
		pack.Write.PostStatus = pack.Write.PreStatus
		problemsContain(t, pack, "identical but oracle.rule claims")
	}
	// Status moved (200 -> 404): state changed even if a
	// canonical hash collided; not this contradiction.
	pack := validV2Pack()
	pack.Oracle.Rule = "state_deleted_by_other"
	pack.Proof = &Proof{Kind: ProofKindStateChange, ValueSHA256: pack.Canary.MarkerSHA256}
	pack.Write.PostStateSHA256 = pack.Write.PreStateSHA256
	if result := Validate(pack); !result.Valid {
		t.Fatalf("delete with moved status rejected: %v", result.Problems)
	}
	// Identical state honestly reported as unchanged.
	pack.Oracle.Verdict = VerdictRefused
	pack.Oracle.Rule = "state_unchanged"
	pack.Write.PostStatus = pack.Write.PreStatus
	pack.Reproduction = Reproduction{Runs: 1}
	if result := Validate(pack); !result.Valid {
		t.Fatalf("honest unchanged-state pack rejected: %v", result.Problems)
	}
}

// cleanup_verified=true with no detail is a bare
// attestation; unverified cleanup needs no detail (the
// false is the honest record).
func TestBindingCleanupVerifiedNeedsDetail(t *testing.T) {
	for _, detail := range []string{"", "  "} {
		pack := validV2Pack()
		pack.Write.CleanupDetail = detail
		problemsContain(t, pack, "cleanup_detail is required")
	}
	pack := validV2Pack()
	pack.Write.CleanupVerified = false
	pack.Write.CleanupDetail = ""
	if result := Validate(pack); !result.Valid {
		t.Fatalf("unverified cleanup without detail rejected: %v", result.Problems)
	}
}
