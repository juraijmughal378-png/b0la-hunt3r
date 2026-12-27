package accessmatrix

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

// Hardening tests: verdict boundaries, the content gate on
// policy_violation, ambiguous expectations, and deterministic
// ordering. Synthetic exchanges only — no lab, no network.

func hardeningMatrix(t *testing.T, own *ownership.OwnershipMap, identities []string, overrides []models.PolicyOverride) *AccessMatrix {
	t.Helper()
	matrix, err := BuildAccessMatrix(own, identities, overrides)
	if err != nil {
		t.Fatalf("BuildAccessMatrix: %v", err)
	}
	if matrix == nil {
		t.Fatal("BuildAccessMatrix returned a nil matrix without an error")
	}
	return matrix
}

// Every status class on both sides of the matrix. The load-bearing
// invariants: a violation needs expected-denied AND 2xx AND content;
// expected-allowed is only confirmed by 2xx with content; a clean
// refusal confirms expected-denied; everything else is inconclusive,
// never a finding and never a confirmation.
func TestHardeningClassifyAccessStatusBoundaries(t *testing.T) {
	own := privateMap()
	matrix := hardeningMatrix(t, own, nil, nil)
	thing42 := objectOf(own, "42") // alice allowed, bob denied

	cases := []struct {
		name     string
		identity string
		status   int
		content  bool
		expected string
		verdict  string
	}{
		// Expected denied (bob on alice's object).
		{"denied 199 with content", "bob", 199, true, Denied, "inconclusive"},
		{"denied 200 with content", "bob", 200, true, Denied, "policy_violation"},
		{"denied 201 with content", "bob", 201, true, Denied, "policy_violation"},
		{"denied 204 with content", "bob", 204, true, Denied, "inconclusive"}, // 204 carries no body (2026-12-27)
		{"denied 299 with content", "bob", 299, true, Denied, "policy_violation"},
		{"denied 300 with content", "bob", 300, true, Denied, "inconclusive"},
		{"denied 301 with content", "bob", 301, true, Denied, "inconclusive"},
		{"denied 200 without content", "bob", 200, false, Denied, "inconclusive"},
		{"denied 204 without content", "bob", 204, false, Denied, "inconclusive"},
		{"denied 401 refusal", "bob", 401, false, Denied, "as_expected"},
		{"denied 403 refusal", "bob", 403, false, Denied, "as_expected"},
		{"denied 404 refusal", "bob", 404, false, Denied, "as_expected"},
		{"denied 400 is not a clean refusal", "bob", 400, false, Denied, "inconclusive"},
		{"denied 405 is not a clean refusal", "bob", 405, false, Denied, "inconclusive"},
		{"denied 429 is not a clean refusal", "bob", 429, false, Denied, "inconclusive"},
		{"denied 500 with content", "bob", 500, true, Denied, "inconclusive"},
		{"denied status 0 with content", "bob", 0, true, Denied, "inconclusive"},
		// Expected allowed (alice on her own object).
		{"allowed 199 with content", "alice", 199, true, Allowed, "inconclusive"},
		{"allowed 200 with content", "alice", 200, true, Allowed, "as_expected"},
		{"allowed 204 with content", "alice", 204, true, Allowed, "inconclusive"},
		{"allowed 299 with content", "alice", 299, true, Allowed, "as_expected"},
		{"allowed 300 with content", "alice", 300, true, Allowed, "inconclusive"},
		{"allowed 200 without content", "alice", 200, false, Allowed, "inconclusive"},
		{"allowed 401 refusal", "alice", 401, false, Allowed, "inconclusive"},
		{"allowed 403 refusal", "alice", 403, false, Allowed, "inconclusive"},
		{"allowed 404 refusal", "alice", 404, false, Allowed, "inconclusive"},
		{"allowed 500 with content", "alice", 500, true, Allowed, "inconclusive"},
		{"allowed status 0 without content", "alice", 0, false, Allowed, "inconclusive"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyAccess(matrix, thing42, tc.identity, tc.status, tc.content)
			if got.Verdict != tc.verdict {
				t.Fatalf("verdict = %q, want %q (detail %q)", got.Verdict, tc.verdict, got.Detail)
			}
			if got.Expected != tc.expected {
				t.Fatalf("expected = %q, want %q", got.Expected, tc.expected)
			}
			if got.IdentityLabel != tc.identity || got.ObjectID != "42" {
				t.Fatalf("verdict identity/object = %q/%q, want %q/42", got.IdentityLabel, got.ObjectID, tc.identity)
			}
			if got.Detail == "" {
				t.Fatal("verdict detail must not be empty")
			}
		})
	}
}

// The violation detail must name both parties and the status, so a
// report built on it is self-contained evidence.
func TestHardeningPolicyViolationDetailNamesParties(t *testing.T) {
	own := privateMap()
	matrix := hardeningMatrix(t, own, nil, nil)
	got := ClassifyAccess(matrix, objectOf(own, "42"), "bob", 200, true)
	if got.Verdict != "policy_violation" {
		t.Fatalf("verdict = %q, want policy_violation", got.Verdict)
	}
	for _, want := range []string{"bob", "alice", "200"} {
		if !strings.Contains(got.Detail, want) {
			t.Fatalf("detail %q does not mention %q", got.Detail, want)
		}
	}
}

// End to end through VerdictsForExchange: status alone never makes a
// violation — the object's content (or its canary) must be in the
// response body.
func TestHardeningVerdictsContentGate(t *testing.T) {
	own := privateMap()
	matrix := hardeningMatrix(t, own, nil, nil)

	// 2xx shell at the object's URL: the URL names 42, the body
	// identifies nothing, so this is inconclusive, not a violation.
	shell := exchange("bob", "GET", base+"/api/things/42", 200, `{"status": "ok"}`, "")
	verdicts := VerdictsForExchange(matrix, own, shell)
	if len(verdicts) != 1 || verdicts[0].ObjectID != "42" || verdicts[0].Verdict != "inconclusive" {
		t.Fatalf("shell verdicts = %+v, want one inconclusive for 42", verdicts)
	}

	// 2xx at alice's URL whose body only identifies bob's own object:
	// 42 stays inconclusive, 43 is as_expected, no violation anywhere.
	other := exchange("bob", "GET", base+"/api/things/42", 200, `{"id": 43, "name": "bob-thing", "secret": "b-secret"}`, "")
	byID := map[string]models.AccessVerdict{}
	for _, v := range VerdictsForExchange(matrix, own, other) {
		byID[v.ObjectID] = v
		if v.Verdict == "policy_violation" {
			t.Fatalf("unexpected policy_violation in %+v", v)
		}
	}
	if byID["42"].Verdict != "inconclusive" || byID["43"].Verdict != "as_expected" {
		t.Fatalf("verdicts by ID = %+v, want 42 inconclusive and 43 as_expected", byID)
	}

	// A neighbouring ID is not this object: 420 in the body is not 42.
	neighbour := exchange("bob", "GET", base+"/api/things/42", 200, `{"id": 420, "name": "someone-else"}`, "")
	for _, v := range VerdictsForExchange(matrix, own, neighbour) {
		if v.ObjectID == "42" && v.Verdict == "policy_violation" {
			t.Fatalf("ID 420 wrongly counted as object 42: %+v", v)
		}
	}
	if ResponseContainsObject(objectOf(own, "42"), neighbour) {
		t.Fatal("body identifying 420 must not count as containing 42")
	}

	// An ID that appears only in the request body is not leaked
	// content, however the response looks.
	requestOnly := exchange("bob", "POST", base+"/api/things/43", 200, `{"status": "ok"}`, `{"id": 42, "secret": "a-secret"}`)
	if ResponseContainsObject(objectOf(own, "42"), requestOnly) {
		t.Fatal("request-body identification must not count as response content")
	}
	for _, v := range VerdictsForExchange(matrix, own, requestOnly) {
		if v.Verdict == "policy_violation" {
			t.Fatalf("request-body-only ID produced a violation: %+v", v)
		}
	}
}

// With a canary marker, the marker — not the bare ID — is the content
// proof, and only in the response body, case-sensitively.
func TestHardeningCanaryGate(t *testing.T) {
	own := ownership.NewOwnershipMap()
	canary := models.OwnedObject{
		ObjectID:       "99",
		OwnerLabel:     "alice",
		SourceEndpoint: "GET " + base + "/api/notes/99",
		CanaryMarker:   "CANARY-XYZ-99",
	}
	own.Register(canary)
	matrix := hardeningMatrix(t, own, []string{"alice", "bob"}, nil)
	if matrix.Expected("bob", "99") != Denied {
		t.Fatalf("bob/99 = %q, want denied", matrix.Expected("bob", "99"))
	}

	// ID present, marker absent: no content proof, no violation.
	noMarker := exchange("bob", "GET", base+"/api/notes/99", 200, `{"id": 99, "note": "redacted"}`, "")
	verdicts := VerdictsForExchange(matrix, own, noMarker)
	if len(verdicts) != 1 || verdicts[0].Verdict != "inconclusive" {
		t.Fatalf("no-marker verdicts = %+v, want one inconclusive", verdicts)
	}
	// Marker present: violation.
	leaked := exchange("bob", "GET", base+"/api/notes/99", 200, `{"id": 99, "note": "CANARY-XYZ-99"}`, "")
	verdicts = VerdictsForExchange(matrix, own, leaked)
	if len(verdicts) != 1 || verdicts[0].Verdict != "policy_violation" {
		t.Fatalf("leaked verdicts = %+v, want one policy_violation", verdicts)
	}
	// The owner receiving the marker is as_expected.
	ownEx := exchange("alice", "GET", base+"/api/notes/99", 200, `{"id": 99, "note": "CANARY-XYZ-99"}`, "")
	verdicts = VerdictsForExchange(matrix, own, ownEx)
	if len(verdicts) != 1 || verdicts[0].Verdict != "as_expected" {
		t.Fatalf("owner verdicts = %+v, want one as_expected", verdicts)
	}
	// Marker matching is case-sensitive and response-only.
	lower := exchange("bob", "GET", base+"/api/notes/99", 200, `{"note": "canary-xyz-99"}`, "")
	if ResponseContainsObject(canary, lower) {
		t.Fatal("lower-cased marker must not count as the canary")
	}
	inRequest := exchange("bob", "POST", base+"/api/notes/99", 200, `{"note": "clean"}`, `{"note": "CANARY-XYZ-99"}`)
	if ResponseContainsObject(canary, inRequest) {
		t.Fatal("marker in the request body must not count as leaked content")
	}
}

// Overrides re-decide verdicts, not just expectations: a shared object
// denied to one identity by override violates when that identity gets
// it, an admin allowed everywhere does not, and a suspended owner
// denied everything violates on their own object.
func TestHardeningOverrideVerdicts(t *testing.T) {
	own := ownership.NewOwnershipMap()
	body := `{"id": 7, "caption": "public post"}`
	own.Observe(exchange("alice", "GET", base+"/community/posts/7", 200, body, ""))
	own.Observe(exchange("bob", "GET", base+"/community/posts/7", 200, body, ""))
	own.Observe(exchange("alice", "GET", base+"/api/things/42", 200, `{"id": 42, "secret": "a-secret"}`, ""))
	post7 := objectOf(own, "7")
	thing42 := objectOf(own, "42")

	matrix := hardeningMatrix(t, own, []string{"alice", "bob", "admin"}, []models.PolicyOverride{
		{IdentityLabel: "bob", ObjectID: "7", Expected: Denied},
		{IdentityLabel: "admin", ObjectID: Wildcard, Expected: Allowed},
		{IdentityLabel: "alice", ObjectID: Wildcard, Expected: Denied},
	})
	if got := ClassifyAccess(matrix, post7, "bob", 200, true); got.Verdict != "policy_violation" || got.Expected != Denied {
		t.Fatalf("bob/7 override-denied shared = %+v, want policy_violation/denied", got)
	}
	if got := ClassifyAccess(matrix, thing42, "admin", 200, true); got.Verdict != "as_expected" || got.Expected != Allowed {
		t.Fatalf("admin/42 wildcard-allowed = %+v, want as_expected/allowed", got)
	}
	if got := ClassifyAccess(matrix, thing42, "alice", 200, true); got.Verdict != "policy_violation" || got.Expected != Denied {
		t.Fatalf("alice/42 suspended owner = %+v, want policy_violation/denied", got)
	}
	// The wildcard does not leak onto identities it does not name.
	if got := ClassifyAccess(matrix, thing42, "bob", 403, false); got.Verdict != "as_expected" || got.Expected != Denied {
		t.Fatalf("bob/42 untouched by overrides = %+v, want as_expected/denied", got)
	}
}

// A non-owner who fetched the same object with different content is a
// conflict party: they join the default roster and are denied. The
// same fetch with identical content makes the object shared instead.
func TestHardeningConflictPartyDeniedSharedPartyAllowed(t *testing.T) {
	conflict := ownership.NewOwnershipMap()
	conflict.Observe(exchange("alice", "GET", base+"/api/things/42", 200, `{"id": 42, "secret": "a-secret"}`, ""))
	conflict.Observe(exchange("bob", "GET", base+"/api/things/42", 200, `{"id": 42, "secret": "different"}`, ""))
	matrix := hardeningMatrix(t, conflict, nil, nil)
	if got := matrix.Identities(); !reflect.DeepEqual(got, []string{"alice", "bob"}) {
		t.Fatalf("conflict identities = %v, want [alice bob]", got)
	}
	if matrix.Expected("bob", "42") != Denied {
		t.Fatalf("conflict bob/42 = %q, want denied", matrix.Expected("bob", "42"))
	}
	if got := matrix.ExpectationFor("bob", objectOf(conflict, "42")); got == nil || got.Basis != "non-owner" {
		t.Fatalf("conflict bob/42 expectation = %+v, want basis non-owner", got)
	}

	shared := ownership.NewOwnershipMap()
	same := `{"id": 42, "secret": "a-secret"}`
	shared.Observe(exchange("alice", "GET", base+"/api/things/42", 200, same, ""))
	shared.Observe(exchange("bob", "GET", base+"/api/things/42", 200, same, ""))
	matrix = hardeningMatrix(t, shared, nil, nil)
	if matrix.Expected("bob", "42") != Allowed {
		t.Fatalf("shared bob/42 = %q, want allowed", matrix.Expected("bob", "42"))
	}
	if got := matrix.ExpectationFor("bob", objectOf(shared, "42")); got == nil || got.Basis != "shared" {
		t.Fatalf("shared bob/42 expectation = %+v, want basis shared", got)
	}
}

// Ambiguity never invents an expectation and never yields a violation:
// a bare ID reused across collections resolves only per endpoint, and
// disagreeing cells for the same pair classify as unknown/inconclusive
// even on a 2xx with content.
func TestHardeningAmbiguousHandling(t *testing.T) {
	own := ownership.NewOwnershipMap()
	own.Observe(exchange("alice", "GET", base+"/api/things/9", 200, `{"id": 9, "secret": "a"}`, ""))
	own.Observe(exchange("bob", "GET", base+"/api/widgets/9", 200, `{"id": 9, "secret": "b"}`, ""))
	matrix := hardeningMatrix(t, own, nil, nil)

	var thing9, widget9 models.OwnedObject
	for _, obj := range own.AllObjects() {
		switch obj.SourceEndpoint {
		case "GET " + base + "/api/things/9":
			thing9 = obj
		case "GET " + base + "/api/widgets/9":
			widget9 = obj
		}
	}
	if matrix.Expected("bob", "9") != "" {
		t.Fatalf("bare bob/9 = %q, want empty (ambiguous)", matrix.Expected("bob", "9"))
	}
	// Endpoint-scoped classification still decides each object.
	if got := ClassifyAccess(matrix, thing9, "bob", 200, true); got.Verdict != "policy_violation" {
		t.Fatalf("bob on alice's thing 9 = %+v, want policy_violation", got)
	}
	if got := ClassifyAccess(matrix, widget9, "bob", 200, true); got.Verdict != "as_expected" {
		t.Fatalf("bob on his widget 9 = %+v, want as_expected", got)
	}
	// An endpoint the matrix does not hold for the ID decides nothing.
	if got := matrix.Expected("bob", "9", "GET "+base+"/api/gadgets/9"); got != "" {
		t.Fatalf("bob/9 at unknown endpoint = %q, want empty", got)
	}
	gadget9 := models.OwnedObject{ObjectID: "9", OwnerLabel: "alice", SourceEndpoint: "GET " + base + "/api/gadgets/9"}
	if got := matrix.ExpectationFor("bob", gadget9); got != nil {
		t.Fatalf("ExpectationFor at unknown endpoint = %+v, want nil", got)
	}
	if got := ClassifyAccess(matrix, gadget9, "bob", 200, true); got.Verdict != "inconclusive" || got.Expected != "unknown" {
		t.Fatalf("classify at unknown endpoint = %+v, want inconclusive/unknown", got)
	}

	// Disagreeing cells for the very same pair: no expectation, no
	// violation, however damning the observation looks.
	disagreeing := &AccessMatrix{expectations: []models.AccessExpectation{
		{IdentityLabel: "bob", ObjectID: "42", SourceEndpoint: "GET " + base + "/api/things/42", Expected: Allowed, Basis: "shared"},
		{IdentityLabel: "bob", ObjectID: "42", SourceEndpoint: "GET " + base + "/api/things/42", Expected: Denied, Basis: "non-owner"},
	}}
	obj42 := models.OwnedObject{ObjectID: "42", OwnerLabel: "alice", SourceEndpoint: "GET " + base + "/api/things/42"}
	if got := disagreeing.ExpectationFor("bob", obj42); got != nil {
		t.Fatalf("disagreeing ExpectationFor = %+v, want nil", got)
	}
	if got := disagreeing.Expected("bob", "42"); got != "" {
		t.Fatalf("disagreeing Expected = %q, want empty", got)
	}
	if got := disagreeing.Expected("bob", "42", obj42.SourceEndpoint); got != "" {
		t.Fatalf("disagreeing endpoint-scoped Expected = %q, want empty", got)
	}
	if got := ClassifyAccess(disagreeing, obj42, "bob", 200, true); got.Verdict != "inconclusive" || got.Expected != "unknown" {
		t.Fatalf("disagreeing classify = %+v, want inconclusive/unknown, never a violation", got)
	}

	// Agreeing duplicate cells resolve to the first cell.
	agreeing := &AccessMatrix{expectations: []models.AccessExpectation{
		{IdentityLabel: "bob", ObjectID: "42", SourceEndpoint: obj42.SourceEndpoint, Expected: Denied, Basis: "non-owner"},
		{IdentityLabel: "bob", ObjectID: "42", SourceEndpoint: obj42.SourceEndpoint, Expected: Denied, Basis: "override"},
	}}
	if got := agreeing.ExpectationFor("bob", obj42); got == nil || got.Basis != "non-owner" {
		t.Fatalf("agreeing ExpectationFor = %+v, want first cell (non-owner)", got)
	}
	if got := agreeing.Expected("bob", "42"); got != Denied {
		t.Fatalf("agreeing Expected = %q, want denied", got)
	}
}

// Override validation is strict and matching is exact: no case folding,
// no trimming, no near-miss object IDs.
func TestHardeningOverrideValidationAndExactMatching(t *testing.T) {
	if Allowed != "allowed" || Denied != "denied" || Wildcard != "*" {
		t.Fatalf("constants = %q/%q/%q, want allowed/denied/*", Allowed, Denied, Wildcard)
	}
	own := privateMap()
	for _, bad := range []string{"", "Allowed", "ALLOWED", " allowed", "allowed ", "allow", "*", "denied\n"} {
		matrix, err := BuildAccessMatrix(own, nil, []models.PolicyOverride{
			{IdentityLabel: "admin", ObjectID: Wildcard, Expected: bad},
		})
		if err == nil {
			t.Fatalf("override Expected %q accepted, want an error", bad)
		}
		if matrix != nil {
			t.Fatalf("override Expected %q returned a matrix alongside the error", bad)
		}
	}

	// "Alice" is a different identity from "alice"; " 42" names no
	// object and changes nothing for bob.
	matrix := hardeningMatrix(t, own, nil, []models.PolicyOverride{
		{IdentityLabel: "Alice", ObjectID: "42", Expected: Allowed},
		{IdentityLabel: "bob", ObjectID: " 42", Expected: Allowed},
	})
	if matrix.Expected("alice", "42") != Allowed || matrix.Expected("Alice", "42") != Allowed {
		t.Fatalf("alice/Alice on 42 = %q/%q, want both allowed", matrix.Expected("alice", "42"), matrix.Expected("Alice", "42"))
	}
	if got := matrix.ExpectationFor("alice", objectOf(own, "42")); got == nil || got.Basis != "owner" {
		t.Fatalf("alice/42 = %+v, want untouched owner cell", got)
	}
	if matrix.Expected("bob", "42") != Denied {
		t.Fatalf("bob/42 = %q, want denied (\" 42\" override must not match)", matrix.Expected("bob", "42"))
	}
	if matrix.Expected("bob", " 42") != "" {
		t.Fatalf("bob/\" 42\" = %q, want empty", matrix.Expected("bob", " 42"))
	}

	// Duplicate overrides for one pair resolve deterministically:
	// the last one in the list wins, for exact and wildcard alike.
	lastDenied := hardeningMatrix(t, own, nil, []models.PolicyOverride{
		{IdentityLabel: "alice", ObjectID: "42", Expected: Allowed},
		{IdentityLabel: "alice", ObjectID: "42", Expected: Denied},
		{IdentityLabel: "bob", ObjectID: Wildcard, Expected: Denied},
		{IdentityLabel: "bob", ObjectID: Wildcard, Expected: Allowed},
	})
	if lastDenied.Expected("alice", "42") != Denied {
		t.Fatalf("duplicate exact override: alice/42 = %q, want denied (last wins)", lastDenied.Expected("alice", "42"))
	}
	if lastDenied.Expected("bob", "42") != Allowed {
		t.Fatalf("duplicate wildcard override: bob/42 = %q, want allowed (last wins)", lastDenied.Expected("bob", "42"))
	}
}

// Roster handling: an explicit empty roster is not the default roster,
// duplicate roster entries collapse, and an override can still add an
// identity to an empty roster.
func TestHardeningRosterHandling(t *testing.T) {
	own := privateMap()

	empty := hardeningMatrix(t, own, []string{}, nil)
	if len(empty.Expectations()) != 0 || len(empty.Identities()) != 0 {
		t.Fatalf("empty roster: expectations=%v identities=%v, want both empty", empty.Expectations(), empty.Identities())
	}
	if empty.Expected("alice", "42") != "" {
		t.Fatalf("empty roster alice/42 = %q, want empty", empty.Expected("alice", "42"))
	}
	if got := ClassifyAccess(empty, objectOf(own, "42"), "alice", 200, true); got.Verdict != "inconclusive" || got.Expected != "unknown" {
		t.Fatalf("empty roster classify = %+v, want inconclusive/unknown", got)
	}

	onlyOverride := hardeningMatrix(t, own, []string{}, []models.PolicyOverride{
		{IdentityLabel: "carol", ObjectID: Wildcard, Expected: Allowed},
	})
	if got := onlyOverride.Identities(); !reflect.DeepEqual(got, []string{"carol"}) {
		t.Fatalf("override-only identities = %v, want [carol]", got)
	}
	if len(onlyOverride.Expectations()) != 2 {
		t.Fatalf("override-only expectations = %d, want 2 (one per object)", len(onlyOverride.Expectations()))
	}

	dupes := hardeningMatrix(t, own, []string{"alice", "alice", "bob", "alice"}, nil)
	if got := dupes.Identities(); !reflect.DeepEqual(got, []string{"alice", "bob"}) {
		t.Fatalf("duplicate roster identities = %v, want [alice bob]", got)
	}
	if len(dupes.Expectations()) != 4 {
		t.Fatalf("duplicate roster expectations = %d, want 4 (no duplicated cells)", len(dupes.Expectations()))
	}

	// An empty ownership map yields an empty matrix, not an error,
	// even with a roster and overrides.
	blank := hardeningMatrix(t, ownership.NewOwnershipMap(), []string{"alice"}, []models.PolicyOverride{
		{IdentityLabel: "admin", ObjectID: Wildcard, Expected: Allowed},
	})
	if len(blank.Expectations()) != 0 || len(blank.Identities()) != 0 {
		t.Fatalf("empty map: expectations=%v identities=%v, want both empty", blank.Expectations(), blank.Identities())
	}
}

// Ordering is build order, never map order or sorted order: objects in
// first-seen order, identities in roster order with override-added
// identities appended in override order — identical on every rebuild.
func TestHardeningDeterministicOrdering(t *testing.T) {
	own := ownership.NewOwnershipMap()
	own.Observe(exchange("carol", "GET", base+"/api/things/44", 200, `{"id": 44, "secret": "c-secret"}`, ""))
	own.Observe(exchange("alice", "GET", base+"/api/things/42", 200, `{"id": 42, "secret": "a-secret"}`, ""))
	own.Observe(exchange("bob", "GET", base+"/api/things/43", 200, `{"id": 43, "secret": "b-secret"}`, ""))
	roster := []string{"bob", "alice"}
	overrides := []models.PolicyOverride{
		{IdentityLabel: "admin", ObjectID: Wildcard, Expected: Allowed},
		{IdentityLabel: "dave", ObjectID: "42", Expected: Allowed},
	}

	cell := func(identity, id, expected, basis string) models.AccessExpectation {
		return models.AccessExpectation{
			IdentityLabel:  identity,
			ObjectID:       id,
			SourceEndpoint: "GET " + base + "/api/things/" + id,
			Expected:       expected,
			Basis:          basis,
		}
	}
	want := []models.AccessExpectation{
		// Object 44 (carol's; carol is not on the roster).
		cell("bob", "44", Denied, "non-owner"),
		cell("alice", "44", Denied, "non-owner"),
		cell("admin", "44", Allowed, "override"),
		cell("dave", "44", Denied, "non-owner"),
		// Object 42 (alice's).
		cell("bob", "42", Denied, "non-owner"),
		cell("alice", "42", Allowed, "owner"),
		cell("admin", "42", Allowed, "override"),
		cell("dave", "42", Allowed, "override"),
		// Object 43 (bob's).
		cell("bob", "43", Allowed, "owner"),
		cell("alice", "43", Denied, "non-owner"),
		cell("admin", "43", Allowed, "override"),
		cell("dave", "43", Denied, "non-owner"),
	}
	wantIdentities := []string{"bob", "alice", "admin", "dave"}

	for i := 0; i < 50; i++ {
		matrix := hardeningMatrix(t, own, roster, overrides)
		if got := matrix.Expectations(); !reflect.DeepEqual(got, want) {
			t.Fatalf("rebuild %d expectations =\n%+v\nwant\n%+v", i, got, want)
		}
		if got := matrix.Identities(); !reflect.DeepEqual(got, wantIdentities) {
			t.Fatalf("rebuild %d identities = %v, want %v", i, got, wantIdentities)
		}
	}
}

// VerdictsForExchange follows first-seen order in the exchange (not
// sorted order), one verdict per distinct known object, skipping
// unknown IDs — identically on every call.
func TestHardeningVerdictsForExchangeOrdering(t *testing.T) {
	own := privateMap()
	matrix := hardeningMatrix(t, own, nil, nil)

	// The URL carries an unknown ID (999, skipped) so the body refs
	// land in the detail-route family context the objects were
	// learned in; ordering then follows the body's first-seen order.
	forward := exchange("bob", "GET", base+"/api/things/999", 200,
		`[{"id": 43, "secret": "b-secret"}, {"id": 42, "secret": "a-secret"}, {"id": 43, "secret": "b-secret"}, {"id": 999, "secret": "ghost"}, {"id": 42, "secret": "a-secret"}]`, "")
	reverse := exchange("bob", "GET", base+"/api/things/999", 200,
		`[{"id": 42, "secret": "a-secret"}, {"id": 999, "secret": "ghost"}, {"id": 43, "secret": "b-secret"}]`, "")

	summarise := func(verdicts []models.AccessVerdict) [][2]string {
		out := make([][2]string, 0, len(verdicts))
		for _, v := range verdicts {
			out = append(out, [2]string{v.ObjectID, v.Verdict})
		}
		return out
	}
	wantForward := [][2]string{{"43", "as_expected"}, {"42", "policy_violation"}}
	wantReverse := [][2]string{{"42", "policy_violation"}, {"43", "as_expected"}}

	first := VerdictsForExchange(matrix, own, forward)
	if got := summarise(first); !reflect.DeepEqual(got, wantForward) {
		t.Fatalf("forward verdicts = %v, want %v", got, wantForward)
	}
	if got := summarise(VerdictsForExchange(matrix, own, reverse)); !reflect.DeepEqual(got, wantReverse) {
		t.Fatalf("reverse verdicts = %v, want %v", got, wantReverse)
	}
	for i := 0; i < 50; i++ {
		if got := VerdictsForExchange(matrix, own, forward); !reflect.DeepEqual(got, first) {
			t.Fatalf("call %d verdicts = %+v, want identical to first call %+v", i, got, first)
		}
	}
}

// Returned slices and expectation pointers are copies: mutating them
// must not rewrite the matrix.
func TestHardeningReturnedValuesAreCopies(t *testing.T) {
	own := privateMap()
	matrix := hardeningMatrix(t, own, nil, nil)
	thing42 := objectOf(own, "42")

	cells := matrix.Expectations()
	for i := range cells {
		cells[i].Expected = "tampered"
		cells[i].IdentityLabel = "mallory"
	}
	if matrix.Expected("alice", "42") != Allowed || matrix.Expected("bob", "42") != Denied {
		t.Fatalf("mutating Expectations() leaked into the matrix: alice=%q bob=%q",
			matrix.Expected("alice", "42"), matrix.Expected("bob", "42"))
	}

	one := matrix.ExpectationFor("bob", thing42)
	if one == nil {
		t.Fatal("ExpectationFor(bob, 42) = nil, want the denied cell")
	}
	one.Expected = Allowed
	one.Basis = "owner"
	if got := matrix.ExpectationFor("bob", thing42); got == nil || got.Expected != Denied || got.Basis != "non-owner" {
		t.Fatalf("mutating ExpectationFor result leaked into the matrix: %+v", got)
	}
	if got := ClassifyAccess(matrix, thing42, "bob", 200, true); got.Verdict != "policy_violation" {
		t.Fatalf("classify after tampering = %+v, want policy_violation", got)
	}

	ids := matrix.Identities()
	ids[0] = "mallory"
	if got := matrix.Identities(); !reflect.DeepEqual(got, []string{"alice", "bob"}) {
		t.Fatalf("mutating Identities() leaked into the matrix: %v", got)
	}
}
