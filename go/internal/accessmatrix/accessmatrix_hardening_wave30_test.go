package accessmatrix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-30 reviewer second pass: ID-spelling canonicalisation,
// canary padding/entropy, and envelope-named collections.
// Synthetic exchanges only — no lab, no network.

// The ownership map keys objects by canonical ID spelling
// (leading zeros, UUID/ObjectId case) but stores the raw
// first-seen spelling. Every accessmatrix comparison used
// the raw spelling, so a leak body naming "042" or a
// lower-cased UUID never matched the object learned as
// "42"/upper-case and the violation was missed.
func TestWave30CanonicalIDSpellingsMatch(t *testing.T) {
	own := privateMap()
	obj := objectOf(own, "42")
	matrix := hardeningMatrix(t, own, nil, nil)

	leak := exchange("bob", "GET", base+"/api/things", 200,
		`[{"id": "042", "name": "alice-thing"}]`, "")
	if !ResponseContainsObject(obj, leak) {
		t.Error("body id \"042\" not recognised as object 42")
	}
	verdicts := VerdictsForExchange(matrix, own, leak)
	found := false
	for _, v := range verdicts {
		if v.ObjectID == "42" && v.Verdict == "policy_violation" {
			found = true
		}
	}
	if !found {
		t.Errorf("verdicts for \"042\" leak = %+v, want a policy_violation for 42", verdicts)
	}
	if got := matrix.Expected("bob", "042"); got != Denied {
		t.Errorf("Expected(bob, 042) = %q, want denied", got)
	}
	spelled := obj
	spelled.ObjectID = "042"
	if got := matrix.ExpectationFor("bob", spelled); got == nil || got.Expected != Denied {
		t.Errorf("ExpectationFor(bob, 042) = %+v, want the denied cell", got)
	}
	// Padding still names no object.
	if got := matrix.Expected("bob", " 42"); got != "" {
		t.Errorf("Expected(bob, \" 42\") = %q, want empty", got)
	}
	padded := exchange("bob", "GET", base+"/api/things", 200,
		`[{"id": " 42 ", "name": "alice-thing"}]`, "")
	if ResponseContainsObject(obj, padded) {
		t.Error("padded body id \" 42 \" counted as object 42")
	}
	// A canonical-spelling override applies; last wins
	// across spellings of one pair.
	overridden := hardeningMatrix(t, own, nil, []models.PolicyOverride{
		{IdentityLabel: "bob", ObjectID: "042", Expected: Allowed},
	})
	if got := overridden.Expected("bob", "42"); got != Allowed {
		t.Errorf("override on 042: Expected(bob, 42) = %q, want allowed", got)
	}

	uuidObj := models.OwnedObject{
		ObjectID:       "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
		OwnerLabel:     "alice",
		SourceEndpoint: "GET " + base + "/api/things/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
	}
	uuidLeak := exchange("bob", "GET", base+"/api/things", 200,
		`[{"id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}]`, "")
	if !ResponseContainsObject(uuidObj, uuidLeak) {
		t.Error("lower-cased UUID body id not recognised")
	}
	oidObj := models.OwnedObject{
		ObjectID:       "507F1F77BCF86CD799439011",
		OwnerLabel:     "alice",
		SourceEndpoint: "GET " + base + "/api/things/507F1F77BCF86CD799439011",
	}
	oidLeak := exchange("bob", "GET", base+"/api/things", 200,
		`[{"id": "507f1f77bcf86cd799439011"}]`, "")
	if !ResponseContainsObject(oidObj, oidLeak) {
		t.Error("lower-cased ObjectId body id not recognised")
	}
}

// A marker recorded with padding is searched for trimmed,
// and a low-entropy periodic marker is not content proof.
func TestWave30CanaryPaddingAndEntropy(t *testing.T) {
	obj := detailObject()
	obj.CanaryMarker = "  CANARY-XYZ-99  "
	leak := exchange("bob", "GET", base+"/api/things/43", 200,
		`{"id": 43, "note": "CANARY-XYZ-99"}`, "")
	if !ResponseContainsObject(obj, leak) {
		t.Error("padded canary marker missed the bare-token leak")
	}
	for _, marker := range []string{"abababab", "123123123", "abcabcabcabc", "aaaaaaaa1"} {
		weak := detailObject()
		weak.CanaryMarker = marker
		unrelated := exchange("bob", "GET", base+"/api/things/43", 200,
			`{"id": 43, "name": "abababab 123123123 abcabcabcabc aaaaaaaa1"}`, "")
		if ResponseContainsObject(weak, unrelated) {
			t.Errorf("low-entropy marker %q counted as content proof", marker)
		}
	}
}

// An aggregate field naming an envelope-named collection
// (api/data/{id}, api/items/{id}) is still that collection:
// stripping envelopes from both ends used to eat the
// collection name itself. A bare envelope for a differently
// named collection still proves nothing.
func TestWave30EnvelopeNamedCollection(t *testing.T) {
	for _, collection := range []string{"data", "items", "results", "records"} {
		obj := models.OwnedObject{
			ObjectID:       "42",
			OwnerLabel:     "alice",
			SourceEndpoint: "GET " + base + "/api/" + collection + "/42",
		}
		leak := exchange("bob", "GET", base+"/api/search", 200,
			`{"`+collection+`": [{"id": 42, "secret": "a-secret"}]}`, "")
		if !ResponseContainsObject(obj, leak) {
			t.Errorf("aggregate {%q: [...]} leak missed for api/%s/{id}", collection, collection)
		}
		nested := exchange("bob", "GET", base+"/api/search", 200,
			`{"data": {"`+collection+`": [{"id": 42}]}}`, "")
		if !ResponseContainsObject(obj, nested) {
			t.Errorf("envelope-wrapped {%q: [...]} leak missed", collection)
		}
	}
	things := detailObject()
	for _, body := range []string{
		`{"data": [{"id": 42}]}`,
		`{"items": [{"id": 42}]}`,
		`{"owner": {"things": [{"id": 42}]}}`,
		`{"things": {"owner": {"id": 42}}}`,
	} {
		ex := exchange("bob", "GET", base+"/api/search", 200, body, "")
		if ResponseContainsObject(things, ex) {
			t.Errorf("body %s counted as the things object, want no proof", body)
		}
	}
}
