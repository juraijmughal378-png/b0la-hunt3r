package telemetrybola

import (
	"encoding/json"
	"testing"
)

// Lane G (2026-12-30): ParseReport's enumeration
// recount matched entries by folded reader without
// refusing a folded duplicate, so two spellings of
// one reader could stand in for a second reader
// whose enumeration entry was deleted. Refused /
// inconclusive rows also lacked Build's identity
// coherence: Build labels unknown-join rows
// inconclusive before refused, and known-join
// refusal statuses refused, never inconclusive.
func TestReview20261230EnumerationDuplicateAndVerdictCoherence(t *testing.T) {
	in := Input{
		Auth: []Auth{
			{Session: "s1", Principal: "Alice"},
			{Session: "s2", Principal: "alice"},
			{Session: "s3", Principal: "bob"},
		},
		Ownership: []Ownership{
			{ObjectID: "1", Owner: "carol"},
			{ObjectID: "2", Owner: "dave"},
		},
		Access: []Access{
			{Session: "s1", ObjectID: "1", Method: "GET", Path: "/o/1", Status: 200},
			{Session: "s2", ObjectID: "1", Method: "GET", Path: "/o/1", Status: 200},
			{Session: "s3", ObjectID: "2", Method: "GET", Path: "/o/2", Status: 200},
		},
	}
	rep, err := Build(in, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Enumeration) != 2 {
		t.Fatalf("enumeration = %+v", rep.Enumeration)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("clean report refused: %v", err)
	}
	// Duplicate alice under her other spelling, delete bob.
	dup := rep
	dup.Enumeration = []Enumeration{
		{Reader: "Alice", DistinctIDs: 1, LongestRun: 1, DistinctOwner: 1},
		{Reader: "alice", DistinctIDs: 1, LongestRun: 1, DistinctOwner: 1},
	}
	raw, _ = json.Marshal(dup)
	if _, err := ParseReport(raw); err == nil {
		t.Error("ParseReport accepted duplicated folded enumeration reader omitting bob")
	}

	// Verdict coherence mutations on a genuine report.
	genuine := base()
	genuine.Access = []Access{
		{Session: "s-b", ObjectID: "101", Method: "GET", Path: "/o/101", Status: 403},
		{Session: "ghost", ObjectID: "101", Method: "GET", Path: "/o/101", Status: 403},
		{Session: "s-b", ObjectID: "101", Method: "GET", Path: "/o/101", Status: 500},
	}
	rep2, err := Build(genuine, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(rep2)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("clean refused/inconclusive report refused: %v", err)
	}
	mutations := []struct {
		name string
		mut  func(*Report)
	}{
		{"refused with unknown reader", func(r *Report) {
			// Row 1 is inconclusive (unknown session);
			// relabel refused and fix headlines.
			r.Rows[1].Verdict = "refused"
			r.Rows[1].Reason = "server refused or hid the object; no successful cross-principal access recorded"
			r.Refused++
			r.Inconclusive--
		}},
		{"inconclusive beside known refusal", func(r *Report) {
			r.Rows[0].Verdict = "inconclusive"
			r.Rows[0].Reason = "non-success status does not prove access was granted or refused"
			r.Refused--
			r.Inconclusive++
		}},
		{"empty report", func(r *Report) {
			*r = Report{SchemaVersion: 1, Notice: Notice, Rows: []Row{}, Enumeration: []Enumeration{}, Gate: Gate{Reasons: []string{}}}
		}},
	}
	for _, m := range mutations {
		mut := rep2
		mut.Rows = append([]Row(nil), rep2.Rows...)
		m.mut(&mut)
		raw, _ := json.Marshal(mut)
		if _, err := ParseReport(raw); err == nil {
			t.Errorf("ParseReport accepted %s", m.name)
		}
	}
}

// Lane G: gate reason order is fixed by gate(); a
// permuted reason list is hand-edited.
func TestReview20261230GateReasonOrderCanonical(t *testing.T) {
	rep, err := Build(base(), Options{FailOnViolation: true, FailOnStateChanging: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Gate.Reasons) != 2 {
		t.Fatalf("gate = %+v", rep.Gate)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("clean report refused: %v", err)
	}
	rep.Gate.Reasons[0], rep.Gate.Reasons[1] = rep.Gate.Reasons[1], rep.Gate.Reasons[0]
	raw, _ = json.Marshal(rep)
	if _, err := ParseReport(raw); err == nil {
		t.Error("ParseReport accepted permuted gate reason order")
	}
}
