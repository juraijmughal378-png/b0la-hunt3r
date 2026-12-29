package oracle

import (
	"strings"
	"testing"
)

// Lane AQ third pass (2026-12-29): marker hashes compared
// byte-exactly in the reproduction combiners while every
// bound check EqualFolds hex, so a second clean run whose
// recorded hash was respelled in upper-case hex (a
// hand-edited artefact spelling of the same digest)
// failed to reproduce. Identity labels still bind
// exactly by design (2026-12-19/22 reviews).
func TestReview20261229cHashCaseReproduces(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	first := Decision{Verdict: Confirmed, Rule: RuleCanaryMarker, Class: ClassObjectRead,
		OwnerLabel: "alice", AccessedAs: "bob", MarkerHash: hash, Reason: "marker"}
	second := first
	second.MarkerHash = strings.ToUpper(hash)
	if got := ConfirmTwice(first, second); !got.Reportable || got.Reproductions != 2 {
		t.Fatalf("upper-case hash second run did not reproduce: %+v", got)
	}
	if got := ClassifyCache(first, second); got.Verdict != Confirmed || got.Rule == RuleCacheLeak {
		t.Fatalf("upper-case hash fresh run classified as cache leak: %+v", got)
	}
	del1 := Decision{Verdict: Confirmed, Rule: RuleStateDeleted, Class: ClassObjectDelete,
		OwnerLabel: "alice", AccessedAs: "bob", MarkerHash: hash, Reason: "gone"}
	del2 := del1
	del2.MarkerHash = strings.ToUpper(hash)
	if got := CombineMarkerless(del1, del2); !got.Reportable || got.Reproductions != 2 {
		t.Fatalf("upper-case hash markerless run did not reproduce: %+v", got)
	}
	// Controls: a different hash, and a respelled identity
	// label (exact binding by design), still do not bind.
	other := second
	other.MarkerHash = strings.Repeat("cd", 32)
	if got := ConfirmTwice(first, other); got.Reportable {
		t.Fatalf("different marker hash reproduced: %+v", got)
	}
	other = first
	other.OwnerLabel = "ALICE"
	if got := ConfirmTwice(first, other); got.Reportable {
		t.Fatalf("identity case variant bound as same finding: %+v", got)
	}
}
