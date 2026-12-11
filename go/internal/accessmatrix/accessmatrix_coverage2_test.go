package accessmatrix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were ExpectationFor's
// disagreeing-cells case, BuildAccessMatrix's
// override for an identity outside the map,
// ResponseContainsObject's mismatched-ref and
// same-family-but-URL-carries-ID cases, and
// VerdictsForExchange's unknown-object ref.
func TestExpectationForDisagreeingCells(t *testing.T) {
	m := &AccessMatrix{expectations: []models.AccessExpectation{
		{IdentityLabel: "alice", ObjectID: "42", SourceEndpoint: "GET /api/things/42", Expected: "allowed", Basis: "owner"},
		{IdentityLabel: "alice", ObjectID: "42", SourceEndpoint: "GET /api/things/42", Expected: "denied", Basis: "non-owner"},
	}}
	obj := models.OwnedObject{ObjectID: "42", SourceEndpoint: "GET /api/things/42"}
	if got := m.ExpectationFor("alice", obj); got != nil {
		t.Fatalf("disagreeing cells = %+v, want nil", got)
	}
	// Agreeing cells return the expectation.
	m.expectations[1].Expected = "allowed"
	if got := m.ExpectationFor("alice", obj); got == nil || got.Expected != "allowed" {
		t.Fatalf("agreeing cells = %+v", got)
	}
}

func TestOverrideAddsNewIdentity(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, []models.PolicyOverride{
		{IdentityLabel: "carol", ObjectID: "42", Expected: "allowed"},
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range matrix.Identities() {
		if id == "carol" {
			found = true
		}
	}
	if !found {
		t.Fatalf("identities = %v, want carol added", matrix.Identities())
	}
	if got := matrix.Expected("carol", "42"); got != "allowed" {
		t.Fatalf("carol/42 = %q, want allowed", got)
	}
}

func TestResponseContainsObjectRefEdges(t *testing.T) {
	own := privateMap()
	obj := objectOf(own, "42")
	// A ref naming a different object is skipped.
	ex := exchange("bob", "GET", base+"/api/things/43", 200, `{"id": 43, "name": "bob-thing"}`, "")
	if ResponseContainsObject(obj, ex) {
		t.Fatalf("other-object ref must not count")
	}
	// Same family, but the URL itself carries the ID:
	// a bare-UUID body produces a ref with an empty
	// field path (family exactly equal), so the
	// URL-carries-ID guard applies and the body
	// identification must not count.
	uuid := "550e8400-e29b-41d4-a716-446655440000"
	m := ownership.NewOwnershipMap()
	m.Observe(exchange("alice", "GET", base+"/api/things/"+uuid, 200, `{"id": "`+uuid+`", "name": "alice-thing"}`, ""))
	uuidObj := objectOf(m, uuid)
	ex = exchange("bob", "GET", base+"/api/things/"+uuid, 200, `"`+uuid+`"`, "")
	if ResponseContainsObject(uuidObj, ex) {
		t.Fatalf("URL-carried ID with bare body ref must not count as body identification")
	}
}

func TestVerdictsForExchangeUnknownObject(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// An exchange referencing an object the map never
	// saw yields no verdicts.
	ex := exchange("bob", "GET", base+"/api/things/999", 200, `{"id": 999, "name": "ghost"}`, "")
	if got := VerdictsForExchange(matrix, own, ex); len(got) != 0 {
		t.Fatalf("unknown object verdicts = %+v", got)
	}
}
