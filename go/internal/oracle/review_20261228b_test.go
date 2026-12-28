package oracle

import (
	"strings"
	"testing"
)

// Review 2026-12-28 second pass (wave AA): mixed-layer
// encodings of the proof value. decodedVariants composed
// two decoding rounds, so a value wrapped in three
// different layers (percent of entity of percent, ...)
// in a control leg did not downgrade, and the same
// spelling in the replay was missed.
func TestReview20261228bTripleMixedEncodingControlsDowngrade(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	// Hyphen wrapped three ways: %2d -> &#37;2d ->
	// %26%2337%3B2d (percent of entity of percent).
	triple := strings.ReplaceAll(marker, "-", "%26%2337%3B2d")
	// \u002d -> &#92;u002d -> %26%2392%3Bu002d.
	triple2 := strings.ReplaceAll(marker, "-", "%26%2392%3Bu002d")
	for name, control := range map[string]string{
		"pct-entity-pct":  triple,
		"pct-entity-uesc": triple2,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay:              result(200, `{"body":"`+marker+`"}`),
			NegativeControlBody: `{"echo":"` + control + `"}`})
		if d.Verdict == Confirmed {
			t.Errorf("%s: triple-mixed control did not downgrade: %+v", name, d)
		}
	}
	// Positive controls: clean controls still confirm, and
	// the triple-mixed spelling in the replay is the proof.
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay:              result(200, `{"body":"`+marker+`"}`),
		NegativeControlBody: `{"error":"not found"}`})
	if d.Verdict != Confirmed {
		t.Fatalf("clean control must still confirm: %+v", d)
	}
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay:              result(200, `{"body":"`+triple+`"}`),
		NegativeControlBody: `{"error":"not found"}`})
	if d.Verdict != Confirmed {
		t.Errorf("triple-mixed replay spelling missed: %+v", d)
	}
}
