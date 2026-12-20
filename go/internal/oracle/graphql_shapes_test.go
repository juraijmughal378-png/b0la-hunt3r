package oracle

// 2026-12-20: GraphQL response shapes judged per field,
// not per response. Partial data (own alias served,
// victim alias null+FORBIDDEN) is defended; the same
// shape with the victim marker under its alias confirms
// even though an errors array is present; a marker
// leaked only inside an errors message still confirms
// (private content left the server); soft-200
// data:null+FORBIDDEN without the marker never does.

import "testing"

func TestJudgeGraphQLPartialAliasShapes(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	// Defended partial data: own object + victim null.
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		OwnerStatus: 200,
		Replay: result(200, `{"data":{"mine":{"body":"bob own"},"theirs":null},`+
			`"errors":[{"message":"FORBIDDEN","path":["theirs"]}]}`)})
	if d.Verdict != NotConfirmed || d.Reportable {
		t.Fatalf("defended partial alias: %+v", d)
	}
	// Leaking partial data: victim marker under its
	// alias, errors array also present for another
	// field — presence of errors must not downgrade.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		OwnerStatus: 200,
		Replay: result(200, `{"data":{"mine":{"body":"bob own"},"theirs":{"body":"`+marker+`"}},`+
			`"errors":[{"message":"FORBIDDEN","path":["other"]}]}`)})
	if d.Verdict != Confirmed || d.FieldPath != "$.data.theirs.body" {
		t.Fatalf("leaking partial alias: %+v", d)
	}
}

func TestJudgeGraphQLBatchAndNodesShapes(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	// Batch array: benign element + leaking element.
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		OwnerStatus: 200,
		Replay: result(200, `[{"data":{"node":{"body":"bob own"}}},`+
			`{"data":{"node":{"body":"`+marker+`"}}}]`)})
	if d.Verdict != Confirmed {
		t.Fatalf("batch leak: %+v", d)
	}
	// Nodes bulk with nulls only: defended.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		OwnerStatus: 200,
		Replay: result(200, `{"data":{"nodes":[{"body":"bob own"},null,null]},`+
			`"errors":[{"message":"FORBIDDEN","path":["nodes",1]}]}`)})
	if d.Verdict != NotConfirmed {
		t.Fatalf("defended nodes: %+v", d)
	}
	// Nodes bulk leaking at position 1.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		OwnerStatus: 200,
		Replay:      result(200, `{"data":{"nodes":[{"body":"bob own"},{"body":"`+marker+`"},null]}}`)})
	if d.Verdict != Confirmed || d.FieldPath != "$.data.nodes[1].body" {
		t.Fatalf("leaking nodes: %+v", d)
	}
}

func TestJudgeGraphQLErrorMessageLeakAndSoft200(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	// Marker only inside errors[].message: private
	// content still left the server under bob.
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		OwnerStatus: 200,
		Replay:      result(200, `{"data":{"node":null},"errors":[{"message":"denied for `+marker+`","path":["node"]}]}`)})
	if d.Verdict != Confirmed {
		t.Fatalf("error-message leak: %+v", d)
	}
	// Soft-200 enforcement without marker: the shape
	// similarity tools flag Bypassed! — never confirmed.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		OwnerStatus: 200,
		Replay:      result(200, `{"data":{"node":null},"errors":[{"message":"FORBIDDEN","extensions":{"code":"FORBIDDEN"},"path":["node"]}]}`)})
	if d.Verdict != NotConfirmed || d.Class != "" {
		t.Fatalf("soft-200 defended: %+v", d)
	}
}
