package accessmatrix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

// Mirrors tests/test_accessmatrix.py case for case. Synthetic
// exchanges only — no lab, no network.

const base = "http://127.0.0.1:8888"

func exchange(label, method, url string, status int, responseBody, requestBody string) models.Exchange {
	return models.Exchange{
		IdentityLabel: label,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   requestBody,
		ResponseBody:  responseBody,
	}
}

func privateMap() *ownership.OwnershipMap {
	m := ownership.NewOwnershipMap()
	m.Observe(exchange(
		"alice", "GET", base+"/api/things/42", 200,
		`{"id": 42, "name": "alice-thing", "secret": "a-secret"}`, "",
	))
	m.Observe(exchange(
		"bob", "GET", base+"/api/things/43", 200,
		`{"id": 43, "name": "bob-thing", "secret": "b-secret"}`, "",
	))
	return m
}

func objectOf(m *ownership.OwnershipMap, objectID string) models.OwnedObject {
	for _, obj := range m.AllObjects() {
		if obj.ObjectID == objectID {
			return obj
		}
	}
	panic("no such object: " + objectID)
}

func TestMatrixDerivationOwnerAndNonOwner(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := matrix.Identities()
	if len(got) != 2 || got[0] != "alice" || got[1] != "bob" {
		t.Fatalf("identities = %v, want [alice bob]", got)
	}
	if len(matrix.Expectations()) != 4 {
		t.Fatalf("expectations = %d, want 4", len(matrix.Expectations()))
	}
	if matrix.Expected("alice", "42") != "allowed" {
		t.Fatalf("alice/42 = %q, want allowed", matrix.Expected("alice", "42"))
	}
	if matrix.Expected("bob", "42") != "denied" {
		t.Fatalf("bob/42 = %q, want denied", matrix.Expected("bob", "42"))
	}
	if matrix.Expected("alice", "43") != "denied" {
		t.Fatalf("alice/43 = %q, want denied", matrix.Expected("alice", "43"))
	}
	if matrix.Expected("bob", "43") != "allowed" {
		t.Fatalf("bob/43 = %q, want allowed", matrix.Expected("bob", "43"))
	}
	thing42 := objectOf(own, "42")
	if got := matrix.ExpectationFor("alice", thing42); got == nil || got.Basis != "owner" {
		t.Fatalf("alice/42 expectation = %+v, want basis owner", got)
	}
	if got := matrix.ExpectationFor("bob", thing42); got == nil || got.Basis != "non-owner" {
		t.Fatalf("bob/42 expectation = %+v, want basis non-owner", got)
	}
}

func TestMatrixSharedObjectAllowedForEveryone(t *testing.T) {
	own := ownership.NewOwnershipMap()
	body := `{"id": 7, "caption": "public post"}`
	own.Observe(exchange("alice", "GET", base+"/community/posts/7", 200, body, ""))
	own.Observe(exchange("bob", "GET", base+"/community/posts/7", 200, body, ""))
	own.Observe(exchange("alice", "GET", base+"/api/things/42", 200, `{"id": 42, "secret": "a-secret"}`, ""))
	if !own.IsShared("7") {
		t.Fatal("object 7 is not shared")
	}
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	post7 := objectOf(own, "7")
	if got := matrix.ExpectationFor("alice", post7); got == nil || got.Basis != "owner" {
		t.Fatalf("alice/7 expectation = %+v, want basis owner", got)
	}
	sharedCell := matrix.ExpectationFor("bob", post7)
	if sharedCell == nil || sharedCell.Expected != "allowed" || sharedCell.Basis != "shared" {
		t.Fatalf("bob/7 expectation = %+v, want allowed/shared", sharedCell)
	}
	// The private object stays denied for the non-owner.
	if matrix.Expected("bob", "42") != "denied" {
		t.Fatalf("bob/42 = %q, want denied", matrix.Expected("bob", "42"))
	}
}

func TestMatrixOverrideWildcardAndExact(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, []string{"alice", "bob", "admin"}, []models.PolicyOverride{
		{IdentityLabel: "admin", ObjectID: "*", Expected: "allowed"},
		{IdentityLabel: "admin", ObjectID: "42", Expected: "denied"},
		{IdentityLabel: "alice", ObjectID: "42", Expected: "denied"},
	})
	if err != nil {
		t.Fatal(err)
	}
	thing42 := objectOf(own, "42")
	thing43 := objectOf(own, "43")
	// Exact-object override beats the identity-wide wildcard.
	admin42 := matrix.ExpectationFor("admin", thing42)
	if admin42 == nil || admin42.Expected != "denied" || admin42.Basis != "override" {
		t.Fatalf("admin/42 = %+v, want denied/override", admin42)
	}
	admin43 := matrix.ExpectationFor("admin", thing43)
	if admin43 == nil || admin43.Expected != "allowed" || admin43.Basis != "override" {
		t.Fatalf("admin/43 = %+v, want allowed/override", admin43)
	}
	// An override can also deny an owner their own object.
	alice42 := matrix.ExpectationFor("alice", thing42)
	if alice42 == nil || alice42.Expected != "denied" || alice42.Basis != "override" {
		t.Fatalf("alice/42 = %+v, want denied/override", alice42)
	}
	// Untouched cells keep the derived defaults.
	if matrix.Expected("bob", "42") != "denied" {
		t.Fatalf("bob/42 = %q, want denied", matrix.Expected("bob", "42"))
	}
	if got := matrix.ExpectationFor("bob", thing42); got == nil || got.Basis != "non-owner" {
		t.Fatalf("bob/42 expectation = %+v, want basis non-owner", got)
	}
}

func TestMatrixOverrideRejectsBadExpected(t *testing.T) {
	own := privateMap()
	_, err := BuildAccessMatrix(own, nil, []models.PolicyOverride{
		{IdentityLabel: "admin", ObjectID: "*", Expected: "maybe"},
	})
	if err == nil {
		t.Fatal("expected an error for a bad override, got none")
	}
}

func TestMatrixExpectedAmbiguousBareID(t *testing.T) {
	own := ownership.NewOwnershipMap()
	own.Observe(exchange("alice", "GET", base+"/api/things/9", 200, `{"id": 9, "secret": "a"}`, ""))
	own.Observe(exchange("bob", "GET", base+"/api/widgets/9", 200, `{"id": 9, "secret": "b"}`, ""))
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// bob is denied alice's thing 9 but owns widget 9: the bare ID
	// has no single expectation, the endpoint-scoped lookup does.
	if matrix.Expected("bob", "9") != "" {
		t.Fatalf("bob/9 = %q, want empty", matrix.Expected("bob", "9"))
	}
	if matrix.Expected("bob", "9", "GET "+base+"/api/things/9") != "denied" {
		t.Fatalf("bob/9 things = %q, want denied", matrix.Expected("bob", "9", "GET "+base+"/api/things/9"))
	}
	if matrix.Expected("bob", "9", "GET "+base+"/api/widgets/9") != "allowed" {
		t.Fatalf("bob/9 widgets = %q, want allowed", matrix.Expected("bob", "9", "GET "+base+"/api/widgets/9"))
	}
	if matrix.Expected("mallory", "9") != "" {
		t.Fatalf("mallory/9 = %q, want empty", matrix.Expected("mallory", "9"))
	}
	if matrix.Expected("alice", "12345") != "" {
		t.Fatalf("alice/12345 = %q, want empty", matrix.Expected("alice", "12345"))
	}
}

func TestClassifyViolationRequiresRealContent(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	thing42 := objectOf(own, "42")
	verdict := ClassifyAccess(matrix, thing42, "bob", 200, true)
	if verdict.Verdict != "policy_violation" {
		t.Fatalf("verdict = %q, want policy_violation", verdict.Verdict)
	}
	if verdict.Expected != "denied" {
		t.Fatalf("expected = %q, want denied", verdict.Expected)
	}
	// A bare 2xx without the object's content is not a violation.
	verdict = ClassifyAccess(matrix, thing42, "bob", 200, false)
	if verdict.Verdict != "inconclusive" {
		t.Fatalf("verdict = %q, want inconclusive", verdict.Verdict)
	}
}

func TestClassifyDeniedAsExpectedOnRefusal(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	thing42 := objectOf(own, "42")
	for _, status := range []int{401, 403, 404} {
		verdict := ClassifyAccess(matrix, thing42, "bob", status, false)
		if verdict.Verdict != "as_expected" {
			t.Fatalf("status %d: verdict = %q, want as_expected", status, verdict.Verdict)
		}
	}
	for _, status := range []int{302, 500} {
		verdict := ClassifyAccess(matrix, thing42, "bob", status, false)
		if verdict.Verdict != "inconclusive" {
			t.Fatalf("status %d: verdict = %q, want inconclusive", status, verdict.Verdict)
		}
	}
}

func TestClassifyAllowedSide(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	thing42 := objectOf(own, "42")
	verdict := ClassifyAccess(matrix, thing42, "alice", 200, true)
	if verdict.Verdict != "as_expected" {
		t.Fatalf("verdict = %q, want as_expected", verdict.Verdict)
	}
	// The owner refused their own object decides nothing here.
	verdict = ClassifyAccess(matrix, thing42, "alice", 403, false)
	if verdict.Verdict != "inconclusive" {
		t.Fatalf("verdict = %q, want inconclusive", verdict.Verdict)
	}
	// Nor does a 2xx that did not actually return the object.
	verdict = ClassifyAccess(matrix, thing42, "alice", 200, false)
	if verdict.Verdict != "inconclusive" {
		t.Fatalf("verdict = %q, want inconclusive", verdict.Verdict)
	}
}

func TestClassifyUnknownPairIsInconclusive(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	thing42 := objectOf(own, "42")
	verdict := ClassifyAccess(matrix, thing42, "mallory", 200, true)
	if verdict.Verdict != "inconclusive" {
		t.Fatalf("verdict = %q, want inconclusive", verdict.Verdict)
	}
	if verdict.Expected != "unknown" {
		t.Fatalf("expected = %q, want unknown", verdict.Expected)
	}
}

func TestResponseContainsObjectCanary(t *testing.T) {
	obj := models.OwnedObject{
		ObjectID:       "99",
		OwnerLabel:     "alice",
		SourceEndpoint: "GET " + base + "/api/notes/99",
		CanaryMarker:   "CANARY-XYZ-99",
	}
	leaked := exchange("bob", "GET", base+"/api/notes/99", 200, `{"note": "contains CANARY-XYZ-99 inside"}`, "")
	if !ResponseContainsObject(obj, leaked) {
		t.Fatal("canary leak not detected")
	}
	clean := exchange("bob", "GET", base+"/api/notes/99", 200, `{"note": "nothing here"}`, "")
	if ResponseContainsObject(obj, clean) {
		t.Fatal("clean response wrongly counted as containing the object")
	}
}

func TestResponseContainsObjectBodyIdentification(t *testing.T) {
	own := privateMap()
	thing42 := objectOf(own, "42")
	leaked := exchange("bob", "GET", base+"/api/things/42", 200, `{"id": 42, "name": "alice-thing", "secret": "a-secret"}`, "")
	if !ResponseContainsObject(thing42, leaked) {
		t.Fatal("leaked object not detected")
	}
	// A 2xx shell that never identifies the object is not content.
	shell := exchange("bob", "GET", base+"/api/things/42", 200, `{"status": "ok"}`, "")
	if ResponseContainsObject(thing42, shell) {
		t.Fatal("shell response wrongly counted as containing the object")
	}
	empty := exchange("bob", "GET", base+"/api/things/42", 200, "", "")
	if ResponseContainsObject(thing42, empty) {
		t.Fatal("empty response wrongly counted as containing the object")
	}
}

func TestVerdictsForExchangeFlagsCrossIdentityLeak(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	leak := exchange("bob", "GET", base+"/api/things/42", 200, `{"id": 42, "name": "alice-thing", "secret": "a-secret"}`, "")
	verdicts := VerdictsForExchange(matrix, own, leak)
	if len(verdicts) != 1 {
		t.Fatalf("verdicts = %d, want 1", len(verdicts))
	}
	if verdicts[0].ObjectID != "42" {
		t.Fatalf("object_id = %q, want 42", verdicts[0].ObjectID)
	}
	if verdicts[0].Verdict != "policy_violation" {
		t.Fatalf("verdict = %q, want policy_violation", verdicts[0].Verdict)
	}
	ownEx := exchange("alice", "GET", base+"/api/things/42", 200, `{"id": 42, "name": "alice-thing", "secret": "a-secret"}`, "")
	verdicts = VerdictsForExchange(matrix, own, ownEx)
	if len(verdicts) != 1 {
		t.Fatalf("verdicts = %d, want 1", len(verdicts))
	}
	if verdicts[0].Verdict != "as_expected" {
		t.Fatalf("verdict = %q, want as_expected", verdicts[0].Verdict)
	}
}

func TestVerdictsForExchangeSharedObjectIsExpected(t *testing.T) {
	own := ownership.NewOwnershipMap()
	body := `{"id": 7, "caption": "public post"}`
	own.Observe(exchange("alice", "GET", base+"/community/posts/7", 200, body, ""))
	own.Observe(exchange("bob", "GET", base+"/community/posts/7", 200, body, ""))
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	verdicts := VerdictsForExchange(matrix, own, exchange("bob", "GET", base+"/community/posts/7", 200, body, ""))
	if len(verdicts) != 1 {
		t.Fatalf("verdicts = %d, want 1", len(verdicts))
	}
	if verdicts[0].Verdict != "as_expected" {
		t.Fatalf("verdict = %q, want as_expected", verdicts[0].Verdict)
	}
}
