package accessmatrix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

// Extra wave 3 hardening (2026-12-20): aggregate/search leaks
// naming the object's own collection, same bare ID leaked from
// two collections in one response, Relay envelope shapes,
// empty override IDs, weak canary markers, nil safety.
// Synthetic exchanges only — no lab, no network.

// An aggregate response naming the object's own collection
// ({"things":[{"id":42}]}) is a leak of alice's thing 42; a
// sibling collection or a nested owner under the same field
// name is not.
func TestWave3CollectionNamedAggregateLeak(t *testing.T) {
	obj := detailObject() // alice's thing 42, GET /api/things/42
	leaks := []struct{ name, url, body string }{
		{"search things", base + "/api/search", `{"things":[{"id":42,"secret":"a-secret"}]}`},
		{"data things", base + "/api/search", `{"data":{"things":[{"id":42}]}}`},
		{"things items", base + "/api/search", `{"things":{"items":[{"id":42}]}}`},
		{"case folded", base + "/api/search", `{"Things":[{"Id":42}]}`},
		{"relay edges node", base + "/api/things", `{"data":{"edges":[{"node":{"id":42,"secret":"x"}}]}}`},
		{"_ID leaf", base + "/api/things", `[{"_ID":42,"secret":"x"}]`},
	}
	for _, tc := range leaks {
		ex := exchange("bob", "GET", tc.url, 200, tc.body, "")
		if !ResponseContainsObject(obj, ex) {
			t.Errorf("%s: ResponseContainsObject = false, want true", tc.name)
		}
	}
	notLeaks := []struct{ name, url, body string }{
		{"sibling widgets", base + "/api/search", `{"widgets":[{"id":42,"secret":"w"}]}`},
		{"nested owner under things", base + "/api/search", `{"things":[{"id":43,"owner":{"id":42}}]}`},
		{"foreign key under things", base + "/api/search", `{"things":[{"id":43,"thing_id":42}]}`},
		{"owner things chain", base + "/api/search", `{"owner":{"things":[{"id":42}]}}`},
		{"graphql node other surface", base + "/graphql", `{"data":{"node":{"id":42}}}`},
	}
	for _, tc := range notLeaks {
		ex := exchange("bob", "GET", tc.url, 200, tc.body, "")
		if ResponseContainsObject(obj, ex) {
			t.Errorf("%s: ResponseContainsObject = true, want false", tc.name)
		}
	}
}

// The same bare ID leaked from two collections in one
// aggregate response earns a verdict per object, not one
// verdict for whichever ref came first.
func TestWave3SameIDTwoCollectionsBothVerdicted(t *testing.T) {
	own := ownership.NewOwnershipMap()
	own.Observe(exchange("alice", "GET", base+"/api/things/42", 200, `{"id":42,"secret":"t"}`, ""))
	own.Observe(exchange("alice", "GET", base+"/api/widgets/42", 200, `{"id":42,"secret":"w"}`, ""))
	own.Observe(exchange("bob", "GET", base+"/api/things/43", 200, `{"id":43}`, ""))
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	leak := exchange("bob", "GET", base+"/api/search", 200,
		`{"things":[{"id":42,"secret":"t"}],"widgets":[{"id":42,"secret":"w"}]}`, "")
	verdicts := VerdictsForExchange(matrix, own, leak)
	violations := 0
	for _, v := range verdicts {
		if v.Verdict == "policy_violation" {
			violations++
		}
	}
	if violations != 2 {
		t.Fatalf("verdicts = %+v, want 2 policy_violations (thing 42 and widget 42)", verdicts)
	}
	// A repeat sighting of one object still earns one verdict.
	again := exchange("bob", "GET", base+"/api/things/42", 200, `{"id":42,"secret":"t"}`, "")
	if got := VerdictsForExchange(matrix, own, again); len(got) != 1 {
		t.Fatalf("repeat sighting verdicts = %+v, want exactly 1", got)
	}
}

// An override with an empty ObjectID is a policy error (it
// would otherwise silently never match); exact matching and
// last-wins repeats keep their settled semantics.
func TestWave3OverrideEmptyObjectID(t *testing.T) {
	own := privateMap()
	if _, err := BuildAccessMatrix(own, nil, []models.PolicyOverride{
		{IdentityLabel: "admin", ObjectID: "", Expected: Allowed},
	}); err == nil {
		t.Error("empty ObjectID override accepted, want error")
	}
	matrix, err := BuildAccessMatrix(own, nil, []models.PolicyOverride{
		{IdentityLabel: "bob", ObjectID: " 42", Expected: Allowed},
		{IdentityLabel: "alice", ObjectID: "42", Expected: Allowed},
		{IdentityLabel: "alice", ObjectID: "42", Expected: Denied},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := matrix.Expected("bob", "42"); got != Denied {
		t.Errorf("padded override bob/42 = %q, want denied (exact matching)", got)
	}
	if got := matrix.Expected("alice", "42"); got != Denied {
		t.Errorf("repeat override alice/42 = %q, want denied (last wins)", got)
	}
}

// A weak canary marker is not content proof: it must not
// fabricate a violation from an unrelated body, and the
// ID-based check still decides when the object is present.
func TestWave3WeakCanaryNotProof(t *testing.T) {
	own := privateMap()
	obj := objectOf(own, "42")
	for _, marker := range []string{" ", "a", "42", "aaaaaaaa", "CANARY"} {
		weak := obj
		weak.CanaryMarker = marker
		unrelated := exchange("bob", "GET", base+"/api/things/43", 200,
			`{"id":43,"name":"banana 42 CANARY aaaaaaaa"}`, "")
		if ResponseContainsObject(weak, unrelated) {
			t.Errorf("marker %q: unrelated body counted as content", marker)
		}
		real := exchange("bob", "GET", base+"/api/things/42", 200,
			`{"id":42,"secret":"a-secret"}`, "")
		if !ResponseContainsObject(weak, real) {
			t.Errorf("marker %q: real object body missed (ID check should decide)", marker)
		}
	}
	strong := obj
	strong.CanaryMarker = "b0la-canary-0123456789abcdef"
	leak := exchange("bob", "GET", base+"/api/things/43", 200,
		`{"id":43,"note":"b0la-canary-0123456789abcdef"}`, "")
	if !ResponseContainsObject(strong, leak) {
		t.Error("strong canary marker leak missed")
	}
}

// Nil matrix / nil ownership map degrade to inconclusive /
// error, never panic.
func TestWave3NilSafety(t *testing.T) {
	own := privateMap()
	obj := objectOf(own, "42")
	if _, err := BuildAccessMatrix(nil, nil, nil); err == nil {
		t.Error("BuildAccessMatrix(nil) err = nil, want error")
	}
	var matrix *AccessMatrix
	if got := matrix.Identities(); len(got) != 0 {
		t.Errorf("nil Identities = %v", got)
	}
	if got := matrix.Expectations(); len(got) != 0 {
		t.Errorf("nil Expectations = %v", got)
	}
	if got := matrix.Expected("bob", "42"); got != "" {
		t.Errorf("nil Expected = %q", got)
	}
	if got := matrix.ExpectationFor("bob", obj); got != nil {
		t.Errorf("nil ExpectationFor = %+v", got)
	}
	if v := ClassifyAccess(nil, obj, "bob", 200, true); v.Verdict != "inconclusive" {
		t.Errorf("nil ClassifyAccess = %+v, want inconclusive", v)
	}
	ex := exchange("bob", "GET", base+"/api/things/42", 200, `{"id":42}`, "")
	if got := VerdictsForExchange(nil, own, ex); len(got) != 0 {
		t.Errorf("nil matrix verdicts = %+v", got)
	}
	real, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := VerdictsForExchange(real, nil, ex); len(got) != 0 {
		t.Errorf("nil ownership verdicts = %+v", got)
	}
}
