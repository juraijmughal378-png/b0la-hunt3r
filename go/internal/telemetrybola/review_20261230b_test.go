package telemetrybola

import (
	"encoding/json"
	"fmt"
	"testing"
)

// Lane BU wave10 second pass (2026-12-30): gate()
// emits enumeration reasons all-or-nothing — one per
// flagged reader when FailOnEnumeration is set, none
// otherwise — but ParseReport accepted any subset, so
// deleting one of two flagged readers' gate reasons
// produced a report no Options could emit, understating
// which readers tripped the gate.
func TestReview20261230bGateEnumerationReasonsAllOrNothing(t *testing.T) {
	in := Input{Auth: []Auth{
		{Session: "s-b", Principal: "bob"},
		{Session: "s-c", Principal: "carol"},
	}}
	for i := 200; i < 205; i++ {
		in.Ownership = append(in.Ownership, Ownership{ObjectID: fmt.Sprint(i), Owner: "alice"})
		in.Access = append(in.Access,
			Access{Session: "s-b", ObjectID: fmt.Sprint(i), Method: "GET", Path: "/o", Status: 200},
			Access{Session: "s-c", ObjectID: fmt.Sprint(i), Method: "GET", Path: "/o", Status: 200})
	}
	rep, err := Build(in, Options{FailOnEnumeration: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Enumeration) != 2 || !rep.Enumeration[0].Flagged || !rep.Enumeration[1].Flagged ||
		len(rep.Gate.Reasons) != 2 || !rep.Gate.Tripped {
		t.Fatalf("enumeration/gate = %+v / %+v", rep.Enumeration, rep.Gate)
	}
	// Positive control: the genuine all-flagged gate.
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("clean report refused: %v", err)
	}
	// Positive control: no enumeration reasons at all is
	// the FailOnEnumeration=false gate and must pass.
	none := rep
	none.Gate = Gate{Tripped: false, Reasons: []string{}}
	raw, _ = json.Marshal(none)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("gate-pass report refused: %v", err)
	}
	// Exactly one of the two flagged readers' reasons is
	// impossible under any Options.
	for drop := 0; drop < 2; drop++ {
		partial := rep
		partial.Gate = Gate{Tripped: true, Reasons: []string{rep.Gate.Reasons[1-drop]}}
		raw, _ = json.Marshal(partial)
		if _, err := ParseReport(raw); err == nil {
			t.Errorf("ParseReport accepted gate with only %q of two flagged readers", partial.Gate.Reasons[0])
		}
	}
}
