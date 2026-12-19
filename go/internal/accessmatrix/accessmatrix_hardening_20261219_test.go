package accessmatrix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

// Adversarial hardening, 2026-12-19: collection-leak bridging
// false positives, shared/public downgrade, identity case
// handling, and canary-marker leakage. Synthetic exchanges
// only — no lab, no network.
//
// The load-bearing rule throughout: a nested or foreign-key ID
// naming the same number as a private object is a different
// object (an owner, a related row), never proof the private
// object's content was returned; shared marking earned by one
// kind of ID must not downgrade a private object that merely
// shares the number; identity labels are case-sensitive but
// padding-insensitive exactly as the ownership map treats
// them; and a canary marker in a response body is content
// proof even when no extracted ID ref names the canary object.

// A private detail object (alice's thing 42) must not count as
// contained when the same number appears only as a nested
// owner ID or a foreign key — at the collection URL, at a
// sibling detail URL, or under a list envelope. The collection
// bridge already rejected these shapes; the same-family prefix
// check must reject them too.
func TestHardening20261219NestedAndForeignKeyIDsAreNotContent(t *testing.T) {
	obj := detailObject() // alice's thing 42, GET /api/things/42
	cases := []struct {
		name string
		url  string
		body string
	}{
		{"detail owner nested id", base + "/api/things/43", `{"id": 43, "owner": {"id": 42, "name": "alice"}}`},
		{"detail foreign key", base + "/api/things/43", `{"id": 43, "thing_id": 42}`},
		{"detail owner_id", base + "/api/things/43", `{"id": 43, "owner_id": 42}`},
		{"detail related nested id", base + "/api/things/43", `{"id": 43, "related": {"id": 42}}`},
		{"detail envelope owner id", base + "/api/things/43", `{"data": {"id": 43, "owner": {"id": 42}}}`},
		{"collection envelope owner id", base + "/api/things", `{"items": [{"id": 43, "owner": {"id": 42}}]}`},
		{"collection data owner id", base + "/api/things", `{"data": {"owner": {"id": 42}}}`},
		{"collection items foreign key", base + "/api/things", `{"items": [{"id": 43, "thing_id": 42}]}`},
		{"collection items_id field", base + "/api/things", `{"items_id": 42}`},
		{"own detail url owner id only", base + "/api/things/42", `{"owner": {"id": 42, "name": "alice"}}`},
		{"own detail url foreign key only", base + "/api/things/42", `{"thing_id": 42, "status": "ok"}`},
	}
	for _, tc := range cases {
		ex := exchange("bob", "GET", tc.url, 200, tc.body, "")
		if ResponseContainsObject(obj, ex) {
			t.Errorf("%s: ResponseContainsObject = true, want false (nested/foreign-key ID is not the object)", tc.name)
		}
	}
}

// Element-identity shapes that must still count: chained list
// envelopes, PascalCase envelope/leaf spellings (.NET-style
// Id/ID), and Mongo-style _id — at the collection URL (bridge)
// and at the detail URL (same family).
func TestHardening20261219ElementIdentityShapesStillCount(t *testing.T) {
	obj := detailObject()
	cases := []struct {
		name string
		url  string
		body string
	}{
		{"chained envelopes", base + "/api/things", `{"data": {"items": [{"id": 42, "name": "alice-thing"}]}}`},
		{"pascal envelope and leaf", base + "/api/things", `{"Items": [{"Id": 42, "name": "alice-thing"}]}`},
		{"upper envelope and leaf", base + "/api/things", `{"DATA": [{"ID": 42}]}`},
		{"mongo _id element", base + "/api/things", `[{"_id": 42, "name": "alice-thing"}]`},
		{"mongo _id envelope", base + "/api/things", `{"items": [{"_id": 42}]}`},
		{"detail _id", base + "/api/things/42", `{"_id": 42, "secret": "a-secret"}`},
		{"detail Id leaf", base + "/api/things/42", `{"Id": 42, "secret": "a-secret"}`},
		{"detail data envelope", base + "/api/things/42", `{"data": {"id": 42, "secret": "a-secret"}}`},
		{"detail result envelope", base + "/api/things/42", `{"result": {"id": 42, "secret": "a-secret"}}`},
	}
	for _, tc := range cases {
		ex := exchange("bob", "GET", tc.url, 200, tc.body, "")
		if !ResponseContainsObject(obj, ex) {
			t.Errorf("%s: ResponseContainsObject = false, want true (element identity)", tc.name)
		}
	}
	// Root collection: the parent of /{id} is / itself.
	rootObj := models.OwnedObject{ObjectID: "42", OwnerLabel: "alice", SourceEndpoint: "GET " + base + "/42"}
	rootList := exchange("bob", "GET", base+"/", 200, `[{"id": 42, "name": "alice-thing"}]`, "")
	if !ResponseContainsObject(rootObj, rootList) {
		t.Error("root collection leak not recognised")
	}
}

// End to end: nested/foreign-key sightings and unexplained
// sibling-collection refs must never produce a
// policy_violation — and a refusal from an unrelated
// collection must not be reported as as_expected for the
// private object, which would be false assurance.
func TestHardening20261219NoFalseViolationOrFalseAssurance(t *testing.T) {
	own := privateMap()
	matrix := hardeningMatrix(t, own, nil, nil)

	noViolation := []struct {
		name string
		ex   models.Exchange
	}{
		{"bob detail owner id", exchange("bob", "GET", base+"/api/things/43", 200, `{"id": 43, "owner": {"id": 42, "name": "alice"}}`, "")},
		{"bob list owner id", exchange("bob", "GET", base+"/api/things", 200, `[{"id": 43, "owner": {"id": 42}}]`, "")},
		{"bob detail foreign key", exchange("bob", "GET", base+"/api/things/43", 200, `{"id": 43, "thing_id": 42}`, "")},
	}
	for _, tc := range noViolation {
		for _, v := range VerdictsForExchange(matrix, own, tc.ex) {
			if v.ObjectID == "42" && v.Verdict == "policy_violation" {
				t.Errorf("%s: verdict for 42 = %+v, want no policy_violation", tc.name, v)
			}
		}
	}

	// A 403 from a sibling collection reusing the bare ID says
	// nothing about alice's thing 42.
	sibling := exchange("bob", "GET", base+"/api/widgets/42", 403, `{"error": "forbidden"}`, "")
	for _, v := range VerdictsForExchange(matrix, own, sibling) {
		if v.ObjectID == "42" {
			t.Errorf("sibling-collection refusal produced a verdict for thing 42: %+v, want none", v)
		}
	}
	// Same for an unrelated search endpoint naming the ID.
	search := exchange("bob", "GET", base+"/api/search", 403, `{"results": [{"id": 42}]}`, "")
	for _, v := range VerdictsForExchange(matrix, own, search) {
		if v.ObjectID == "42" && v.Verdict == "as_expected" {
			t.Errorf("search refusal reported as_expected for thing 42: %+v", v)
		}
	}
}

// Shared/public downgrade must stay scoped to the object kind
// that earned it: a shared sibling collection reusing the ID,
// a shared collection element in another collection, and a
// shared nested owner ID must none of them downgrade alice's
// private thing 42 to allowed-for-everyone.
func TestHardening20261219SharedMarkingDoesNotDowngradePrivateObject(t *testing.T) {
	// Shared widget 7 + private thing 7.
	own := ownership.NewOwnershipMap()
	widget := `{"id": 7, "caption": "public widget"}`
	own.Observe(exchange("alice", "GET", base+"/api/widgets/7", 200, widget, ""))
	own.Observe(exchange("bob", "GET", base+"/api/widgets/7", 200, widget, ""))
	own.Observe(exchange("alice", "GET", base+"/api/things/7", 200, `{"id": 7, "secret": "a-secret"}`, ""))
	own.Observe(exchange("bob", "GET", base+"/api/things/8", 200, `{"id": 8, "secret": "b-secret"}`, ""))
	matrix := hardeningMatrix(t, own, nil, nil)
	if got := matrix.Expected("bob", "7", "GET "+base+"/api/things/7"); got != Denied {
		t.Errorf("bob/private thing 7 = %q, want denied (shared widget must not downgrade it)", got)
	}
	if got := matrix.Expected("bob", "7", "GET "+base+"/api/widgets/7"); got != Allowed {
		t.Errorf("bob/shared widget 7 = %q, want allowed", got)
	}

	// Both identities fetch bob's thing 43, whose nested owner
	// is user 42, with identical content: the owner-ID sighting
	// is shared, but alice's private thing 42 is not public.
	own2 := ownership.NewOwnershipMap()
	own2.Observe(exchange("alice", "GET", base+"/api/things/42", 200, `{"id": 42, "secret": "a-secret"}`, ""))
	shared43 := `{"id": 43, "name": "bob-thing", "owner": {"id": 42, "name": "alice"}}`
	own2.Observe(exchange("alice", "GET", base+"/api/things/43", 200, shared43, ""))
	own2.Observe(exchange("bob", "GET", base+"/api/things/43", 200, shared43, ""))
	matrix2 := hardeningMatrix(t, own2, nil, nil)
	if got := matrix2.Expected("bob", "42", "GET "+base+"/api/things/42"); got != Denied {
		t.Errorf("bob/private thing 42 = %q, want denied (shared nested owner.id must not downgrade it)", got)
	}
	thing42 := models.OwnedObject{ObjectID: "42", OwnerLabel: "alice", SourceEndpoint: "GET " + base + "/api/things/42"}
	if got := ClassifyAccess(matrix2, thing42, "bob", 200, true); got.Verdict != "policy_violation" {
		t.Errorf("bob receiving private thing 42 = %+v, want policy_violation", got)
	}
}

// A genuinely shared object stays allowed for a third identity
// that never fetched it (public means public), but an explicit
// override still re-denies it for one identity.
func TestHardening20261219SharedObjectThirdPartyAndOverride(t *testing.T) {
	own := ownership.NewOwnershipMap()
	body := `{"id": 7, "caption": "public post"}`
	own.Observe(exchange("alice", "GET", base+"/community/posts/7", 200, body, ""))
	own.Observe(exchange("bob", "GET", base+"/community/posts/7", 200, body, ""))
	matrix := hardeningMatrix(t, own, []string{"alice", "bob", "carol"}, nil)
	post7 := objectOf(own, "7")
	if got := matrix.ExpectationFor("carol", post7); got == nil || got.Expected != Allowed || got.Basis != "shared" {
		t.Errorf("carol/shared post 7 = %+v, want allowed/shared", got)
	}
	denied := hardeningMatrix(t, own, []string{"alice", "bob", "carol"}, []models.PolicyOverride{
		{IdentityLabel: "carol", ObjectID: "7", Expected: Denied},
	})
	if got := ClassifyAccess(denied, post7, "carol", 200, true); got.Verdict != "policy_violation" {
		t.Errorf("carol override-denied shared post = %+v, want policy_violation", got)
	}
}

// Identity labels are case-sensitive (ALICE is not alice: no
// false allowed, no false violation — unknown/inconclusive),
// but padding and format characters fold exactly as the
// ownership map folds them, so an exchange the map attributed
// to alice is classified as alice, not as a stranger.
func TestHardening20261219IdentityCaseAndPadding(t *testing.T) {
	own := privateMap()
	matrix := hardeningMatrix(t, own, nil, nil)
	thing42 := objectOf(own, "42")

	for _, label := range []string{"ALICE", "Alice", "aLiCe"} {
		if got := matrix.Expected(label, "42"); got != "" {
			t.Errorf("Expected(%q, 42) = %q, want empty (case-sensitive)", label, got)
		}
		if got := ClassifyAccess(matrix, thing42, label, 200, true); got.Verdict != "inconclusive" || got.Expected != "unknown" {
			t.Errorf("ClassifyAccess(%q) = %+v, want inconclusive/unknown", label, got)
		}
	}

	// Padding / format characters: same identity the ownership
	// map would have recorded.
	for _, label := range []string{" alice ", "\talice\n", "al\u200bice", "alice bob"} {
		if got := matrix.Expected(label, "42"); got != Allowed {
			t.Errorf("Expected(%q, 42) = %q, want allowed (padding folds like ownership)", label, got)
		}
	}
	leak := exchange(" bob ", "GET", base+"/api/things/42", 200, `{"id": 42, "secret": "a-secret"}`, "")
	verdicts := VerdictsForExchange(matrix, own, leak)
	if len(verdicts) != 1 || verdicts[0].Verdict != "policy_violation" || verdicts[0].IdentityLabel != "bob" {
		t.Errorf("padded bob leak verdicts = %+v, want one policy_violation for bob", verdicts)
	}
	ownEx := exchange(" alice ", "GET", base+"/api/things/42", 200, `{"id": 42, "secret": "a-secret"}`, "")
	verdicts = VerdictsForExchange(matrix, own, ownEx)
	if len(verdicts) != 1 || verdicts[0].Verdict != "as_expected" || verdicts[0].IdentityLabel != "alice" {
		t.Errorf("padded alice verdicts = %+v, want one as_expected for alice", verdicts)
	}

	// Roster and override labels fold the same way; a
	// case-mismatched override still does not apply.
	padded := hardeningMatrix(t, own, []string{" alice ", "bob"}, []models.PolicyOverride{
		{IdentityLabel: " bob ", ObjectID: "42", Expected: Allowed},
		{IdentityLabel: "ALICE", ObjectID: "42", Expected: Denied},
	})
	if got := padded.Expected("alice", "42"); got != Allowed {
		t.Errorf("padded roster alice/42 = %q, want allowed (owner)", got)
	}
	if got := padded.Expected("bob", "42"); got != Allowed {
		t.Errorf("padded override bob/42 = %q, want allowed (override applies)", got)
	}
	if got := padded.Expected("ALICE", "42"); got != Denied {
		t.Errorf("ALICE/42 = %q, want denied (its own override, not alice's owner cell)", got)
	}

	// No identity is not an identity: blank labels get no cell
	// and no verdict but unknown/inconclusive, even with a
	// wildcard override naming the blank label.
	blank := hardeningMatrix(t, own, []string{"", "  ", "alice", "bob"}, []models.PolicyOverride{
		{IdentityLabel: " ", ObjectID: Wildcard, Expected: Allowed},
	})
	for _, id := range blank.Identities() {
		if id == "" {
			t.Errorf("blank roster identity produced cells: identities = %v", blank.Identities())
		}
	}
	if got := blank.Expected("", "42"); got != "" {
		t.Errorf("blank identity/42 = %q, want empty", got)
	}
	if got := ClassifyAccess(blank, thing42, "  ", 200, true); got.Verdict != "inconclusive" || got.Expected != "unknown" {
		t.Errorf("blank identity classify = %+v, want inconclusive/unknown", got)
	}
}

// Canary-marker leakage: the marker in a response body is
// content proof even when no extracted ID ref names the canary
// object — marker-only bodies, markers riding inside another
// object's element, and markers hidden behind a same-ID
// namesake from another collection must all surface. The
// marker in the request body, or lower-cased, proves nothing.
func TestHardening20261219CanaryMarkerLeakageWithoutIDRef(t *testing.T) {
	own := ownership.NewOwnershipMap()
	canary := models.OwnedObject{
		ObjectID:       "99",
		OwnerLabel:     "alice",
		SourceEndpoint: "GET " + base + "/api/notes/99",
		CanaryMarker:   "CANARY-XYZ-99",
	}
	own.Register(canary)
	own.Observe(exchange("bob", "GET", base+"/api/things/43", 200, `{"id": 43, "name": "bob-thing"}`, ""))
	matrix := hardeningMatrix(t, own, []string{"alice", "bob"}, nil)

	verdictFor := func(ex models.Exchange, id string) (models.AccessVerdict, bool) {
		for _, v := range VerdictsForExchange(matrix, own, ex) {
			if v.ObjectID == id {
				return v, true
			}
		}
		return models.AccessVerdict{}, false
	}

	// Marker-only body, no ID anywhere.
	markerOnly := exchange("bob", "GET", base+"/api/notes", 200, `{"note": "CANARY-XYZ-99"}`, "")
	if v, ok := verdictFor(markerOnly, "99"); !ok || v.Verdict != "policy_violation" {
		t.Errorf("marker-only leak verdict = %+v (found %v), want policy_violation for 99", v, ok)
	}
	// Marker riding inside bob's own object's element.
	riding := exchange("bob", "GET", base+"/api/things", 200, `[{"id": 43, "note": "CANARY-XYZ-99"}]`, "")
	if v, ok := verdictFor(riding, "99"); !ok || v.Verdict != "policy_violation" {
		t.Errorf("marker-in-other-element verdict = %+v (found %v), want policy_violation for 99", v, ok)
	}
	if v, ok := verdictFor(riding, "43"); !ok || v.Verdict != "as_expected" {
		t.Errorf("bob own thing verdict = %+v (found %v), want as_expected for 43", v, ok)
	}
	// The owner receiving the marker is as_expected, even
	// without an ID ref.
	ownerEx := exchange("alice", "GET", base+"/api/notes", 200, `{"note": "CANARY-XYZ-99"}`, "")
	if v, ok := verdictFor(ownerEx, "99"); !ok || v.Verdict != "as_expected" {
		t.Errorf("owner marker verdict = %+v (found %v), want as_expected for 99", v, ok)
	}
	// Marker only in the request body: no leak, no violation.
	inRequest := exchange("bob", "POST", base+"/api/things/43", 200, `{"status": "ok"}`, `{"note": "CANARY-XYZ-99"}`)
	if v, ok := verdictFor(inRequest, "99"); ok && v.Verdict == "policy_violation" {
		t.Errorf("request-body marker produced a violation: %+v", v)
	}
	// Lower-cased marker is not the marker.
	lower := exchange("bob", "GET", base+"/api/notes", 200, `{"note": "canary-xyz-99"}`, "")
	if v, ok := verdictFor(lower, "99"); ok && v.Verdict == "policy_violation" {
		t.Errorf("lower-cased marker produced a violation: %+v", v)
	}
}

// A same-ID namesake from another collection must not hide a
// canary leak: bob's widget 99 is his, alice's note 99 carries
// the marker, and a response naming widget 99 while carrying
// the marker is still a violation for the note.
func TestHardening20261219CanaryNotHiddenByNamesake(t *testing.T) {
	own := ownership.NewOwnershipMap()
	own.Register(models.OwnedObject{
		ObjectID:       "99",
		OwnerLabel:     "alice",
		SourceEndpoint: "GET " + base + "/api/notes/99",
		CanaryMarker:   "CANARY-XYZ-99",
	})
	own.Observe(exchange("bob", "GET", base+"/api/widgets/99", 200, `{"id": 99, "name": "bob-widget"}`, ""))
	matrix := hardeningMatrix(t, own, []string{"alice", "bob"}, nil)

	ex := exchange("bob", "GET", base+"/api/widgets/99", 200, `{"id": 99, "name": "bob-widget", "note": "CANARY-XYZ-99"}`, "")
	found := false
	for _, v := range VerdictsForExchange(matrix, own, ex) {
		if v.Verdict == "policy_violation" {
			found = true
		}
	}
	if !found {
		t.Errorf("canary leak behind widget namesake produced no policy_violation: %+v", VerdictsForExchange(matrix, own, ex))
	}
}

// A refusal status whose body nevertheless carries the
// object's content is not as_expected — that would be false
// assurance. It stays inconclusive (status alone never makes
// a finding here), never a clean refusal.
func TestHardening20261219RefusalWithContentIsNotAsExpected(t *testing.T) {
	own := privateMap()
	matrix := hardeningMatrix(t, own, nil, nil)
	thing42 := objectOf(own, "42")
	for _, status := range []int{401, 403, 404} {
		got := ClassifyAccess(matrix, thing42, "bob", status, true)
		if got.Verdict == "as_expected" {
			t.Errorf("denied %d with content = as_expected, want inconclusive (content leaked in refusal body)", status)
		}
		if got.Verdict != "inconclusive" {
			t.Errorf("denied %d with content = %q, want inconclusive", status, got.Verdict)
		}
		// Clean refusal without content is still as_expected.
		if got := ClassifyAccess(matrix, thing42, "bob", status, false); got.Verdict != "as_expected" {
			t.Errorf("denied %d without content = %q, want as_expected", status, got.Verdict)
		}
	}
}
