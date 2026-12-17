package accessmatrix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

// Collection/list-endpoint bridging (2026-12-17): an object
// learned from a detail endpoint (family api/things/{id})
// leaking through the collection endpoint (GET /api/things,
// body [{"id":42,...}]) must classify as content present —
// before bridging it was inconclusive (DESIGN.md known gap,
// 2026-12-15). Bridging stays conservative: only the parent
// collection of the detail family, only an element-identity
// field (id / items.id / data.id ...), never a nested owner
// or foreign-key id, never a sibling collection.

func detailObject() models.OwnedObject {
	return models.OwnedObject{
		ObjectID:       "42",
		OwnerLabel:     "alice",
		SourceEndpoint: "GET " + base + "/api/things/42",
	}
}

func TestCollectionListLeakContainsObject(t *testing.T) {
	obj := detailObject()
	cases := []struct {
		name string
		url  string
		body string
	}{
		{"bare array", base + "/api/things", `[{"id": 42, "name": "alice-thing"}]`},
		{"items envelope", base + "/api/things", `{"items": [{"id": 42, "name": "alice-thing"}]}`},
		{"data envelope", base + "/api/things", `{"data": [{"id": 42}]}`},
		{"results envelope", base + "/api/things", `{"results": [{"id": 42}], "count": 1}`},
		{"trailing slash", base + "/api/things/", `[{"id": 42}]`},
	}
	for _, tc := range cases {
		ex := exchange("bob", "GET", tc.url, 200, tc.body, "")
		if !ResponseContainsObject(obj, ex) {
			t.Errorf("%s: ResponseContainsObject = false, want true (collection leak)", tc.name)
		}
	}
}

func TestCollectionBridgingStaysConservative(t *testing.T) {
	obj := detailObject()
	cases := []struct {
		name string
		url  string
		body string
	}{
		// Nested owner id names the owner, not the thing.
		{"owner nested id", base + "/api/things", `[{"id": 43, "owner": {"id": 42}}]`},
		// Foreign key is not element identity.
		{"foreign key", base + "/api/things", `[{"id": 43, "thing_id": 42}]`},
		// Sibling collection reusing the bare ID.
		{"sibling collection", base + "/api/widgets", `[{"id": 42, "name": "widget"}]`},
		// Deeper path is a different collection.
		{"sub collection", base + "/api/things/42/parts", `[{"id": 42}]`},
		// ID only in a non-identity string field.
		{"name mentions id", base + "/api/things", `[{"id": 43, "name": "thing 42"}]`},
		// Empty list proves nothing.
		{"empty list", base + "/api/things", `[]`},
	}
	for _, tc := range cases {
		ex := exchange("bob", "GET", tc.url, 200, tc.body, "")
		if ResponseContainsObject(obj, ex) {
			t.Errorf("%s: ResponseContainsObject = true, want false", tc.name)
		}
	}
}

func TestCollectionLeakVerdictIsPolicyViolation(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Bob lists the collection and alice's thing 42 is in it.
	ex := exchange("bob", "GET", base+"/api/things", 200,
		`[{"id": 43, "name": "bob-thing"}, {"id": 42, "name": "alice-thing"}]`, "")
	verdicts := VerdictsForExchange(matrix, own, ex)
	byID := map[string]models.AccessVerdict{}
	for _, v := range verdicts {
		byID[v.ObjectID] = v
	}
	if v := byID["42"]; v.Verdict != "policy_violation" {
		t.Fatalf("bob list verdict for 42 = %+v, want policy_violation", v)
	}
	if v := byID["43"]; v.Verdict != "as_expected" {
		t.Fatalf("bob list verdict for own 43 = %+v, want as_expected", v)
	}
}

func TestNestedCollectionBridging(t *testing.T) {
	obj := models.OwnedObject{
		ObjectID:       "42",
		OwnerLabel:     "alice",
		SourceEndpoint: "GET " + base + "/api/users/7/orders/42",
	}
	ex := exchange("bob", "GET", base+"/api/users/7/orders", 200,
		`[{"id": 42, "total": 10}]`, "")
	if !ResponseContainsObject(obj, ex) {
		t.Fatal("nested collection leak not recognised")
	}
	// Another user's orders collection is a different parent
	// instance but the same family shape; the ID in the body
	// still names alice's order object, so content presence
	// holds — the matrix expectation decides the verdict.
	ex2 := exchange("bob", "GET", base+"/api/users/9/orders", 200,
		`[{"id": 42, "total": 10}]`, "")
	if !ResponseContainsObject(obj, ex2) {
		t.Fatal("cross-parent collection leak not recognised")
	}
}

func TestListLearnedObjectDetailLeak(t *testing.T) {
	// Reverse direction: object learned from alice's list,
	// then bob fetches the detail endpoint and gets it.
	m := ownership.NewOwnershipMap()
	m.Observe(exchange("alice", "GET", base+"/api/things", 200,
		`[{"id": 42, "name": "alice-thing"}]`, ""))
	m.Observe(exchange("bob", "GET", base+"/api/things/43", 200,
		`{"id": 43, "name": "bob-thing"}`, ""))
	matrix, err := BuildAccessMatrix(m, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ex := exchange("bob", "GET", base+"/api/things/42", 200,
		`{"id": 42, "name": "alice-thing"}`, "")
	verdicts := VerdictsForExchange(matrix, m, ex)
	found := false
	for _, v := range verdicts {
		if v.ObjectID == "42" {
			found = true
			if v.Verdict != "policy_violation" {
				t.Fatalf("bob detail verdict for list-learned 42 = %+v, want policy_violation", v)
			}
		}
	}
	if !found {
		t.Fatalf("no verdict for object 42 in %+v", verdicts)
	}
}
