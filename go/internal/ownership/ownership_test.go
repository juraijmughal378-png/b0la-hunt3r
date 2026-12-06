package ownership

import (
	"reflect"
	"strconv"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Mirrors tests/test_ownership.py case for case.

const uuidValue = "3fa85f64-5717-4562-b3fc-2c963f66afa6"

func exchange(label, method, url, requestBody, responseBody string, status int) models.Exchange {
	return models.Exchange{
		IdentityLabel: label,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   requestBody,
		ResponseBody:  responseBody,
	}
}

func getExchange(label, url string) models.Exchange {
	return exchange(label, "GET", url, "", "", 200)
}

func TestExtractIDsFromPathSegments(t *testing.T) {
	e := getExchange("alice", "http://127.0.0.1:8888/identity/api/v2/vehicle/"+uuidValue)
	if got := ExtractObjectIDs(e); !reflect.DeepEqual(got, []string{uuidValue}) {
		t.Fatalf("got %v, want [%s]", got, uuidValue)
	}
	e = getExchange("alice", "http://127.0.0.1:8888/workshop/api/shop/orders/42")
	if got := ExtractObjectIDs(e); !reflect.DeepEqual(got, []string{"42"}) {
		t.Fatalf("got %v, want [42]", got)
	}
}

func TestExtractIgnoresNonIDPathSegments(t *testing.T) {
	e := getExchange("alice", "http://127.0.0.1:3000/rest/products/search")
	if got := ExtractObjectIDs(e); len(got) != 0 {
		t.Fatalf("got %v, want []", got)
	}
}

func TestExtractIDsFromJSONBodies(t *testing.T) {
	e := exchange("alice", "GET", "http://127.0.0.1:8888/x",
		`{"vehicle_id": "veh-1", "note": "hi"}`,
		`{"id": 7, "owner": {"user_id": "u-9"}, "items": [{"order_id": 11}]}`, 200)
	want := []string{"veh-1", "7", "u-9", "11"}
	if got := ExtractObjectIDs(e); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestExtractUUIDValuesAndDedupesInFirstSeenOrder(t *testing.T) {
	e := exchange("alice", "GET", "http://127.0.0.1:8888/api/"+uuidValue, "",
		`{"id": "`+uuidValue+`", "ref": "`+uuidValue+`"}`, 200)
	if got := ExtractObjectIDs(e); !reflect.DeepEqual(got, []string{uuidValue}) {
		t.Fatalf("got %v, want [%s]", got, uuidValue)
	}
}

func TestExtractIgnoresNonJSONBodies(t *testing.T) {
	e := exchange("alice", "GET", "http://127.0.0.1:8888/x",
		"not json at all", "<html>404</html>", 200)
	if got := ExtractObjectIDs(e); len(got) != 0 {
		t.Fatalf("got %v, want []", got)
	}
}

func TestObserveLearnsObjectsForTheRecordingIdentity(t *testing.T) {
	omap := NewOwnershipMap()
	learned := omap.Observe(getExchange("alice", "http://127.0.0.1:8888/workshop/api/shop/orders/42"))
	if len(learned) != 1 || learned[0].ObjectID != "42" {
		t.Fatalf("learned = %+v, want one object 42", learned)
	}
	if learned[0].OwnerLabel != "alice" {
		t.Fatalf("owner = %q, want alice", learned[0].OwnerLabel)
	}
	if learned[0].SourceEndpoint != "GET http://127.0.0.1:8888/workshop/api/shop/orders/42" {
		t.Fatalf("source_endpoint = %q", learned[0].SourceEndpoint)
	}
	if got := omap.OwnerOf("42"); got != "alice" {
		t.Fatalf("owner_of(42) = %q, want alice", got)
	}
	if got := omap.OwnerOf("unknown"); got != "" {
		t.Fatalf("owner_of(unknown) = %q, want empty", got)
	}
}

func TestObserveReturnsOnlyNewlyLearned(t *testing.T) {
	omap := NewOwnershipMap()
	e := getExchange("alice", "http://127.0.0.1:8888/api/orders/42")
	if got := len(omap.Observe(e)); got != 1 {
		t.Fatalf("first observe learned %d, want 1", got)
	}
	if got := omap.Observe(e); len(got) != 0 {
		t.Fatalf("second observe learned %v, want []", got)
	}
}

func TestConflictKeepsFirstOwnerAndIsVisible(t *testing.T) {
	omap := NewOwnershipMap()
	omap.Observe(getExchange("alice", "http://127.0.0.1:8888/api/orders/42"))
	learned := omap.Observe(getExchange("bob", "http://127.0.0.1:8888/api/orders/42"))
	if len(learned) != 0 {
		t.Fatalf("learned = %v, want []", learned)
	}
	if got := omap.OwnerOf("42"); got != "alice" {
		t.Fatalf("owner_of(42) = %q, want alice", got)
	}
	want := [][3]string{{"42", "alice", "bob"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
}

func TestRegisterSeedsCanaryObjectAndConflicts(t *testing.T) {
	omap := NewOwnershipMap()
	canary := models.OwnedObject{
		ObjectID:       "note-1",
		OwnerLabel:     "alice",
		SourceEndpoint: "POST http://127.0.0.1:3000/api/notes",
		CanaryMarker:   "CANARY-XYZ",
	}
	omap.Register(canary)
	if got := omap.OwnerOf("note-1"); got != "alice" {
		t.Fatalf("owner_of = %q, want alice", got)
	}
	if got := omap.AllObjects(); !reflect.DeepEqual(got, []models.OwnedObject{canary}) {
		t.Fatalf("all_objects = %+v, want [%+v]", got, canary)
	}
	omap.Register(models.OwnedObject{
		ObjectID:       "note-1",
		OwnerLabel:     "bob",
		SourceEndpoint: "POST http://127.0.0.1:3000/api/notes",
	})
	if got := omap.OwnerOf("note-1"); got != "alice" {
		t.Fatalf("owner_of = %q, want alice", got)
	}
	want := [][3]string{{"note-1", "alice", "bob"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
}

func TestObjectsOwnedByAndAllObjectsFirstSeenOrder(t *testing.T) {
	omap := NewOwnershipMap()
	omap.Observe(getExchange("alice", "http://127.0.0.1:8888/api/orders/2"))
	omap.Observe(getExchange("bob", "http://127.0.0.1:8888/api/orders/1"))
	omap.Observe(getExchange("alice", "http://127.0.0.1:8888/api/orders/3"))
	ids := func(objs []models.OwnedObject) []string {
		out := []string{}
		for _, o := range objs {
			out = append(out, o.ObjectID)
		}
		return out
	}
	if got := ids(omap.AllObjects()); !reflect.DeepEqual(got, []string{"2", "1", "3"}) {
		t.Fatalf("all_objects = %v, want [2 1 3]", got)
	}
	if got := ids(omap.ObjectsOwnedBy("alice")); !reflect.DeepEqual(got, []string{"2", "3"}) {
		t.Fatalf("alice objects = %v, want [2 3]", got)
	}
	if got := ids(omap.ObjectsOwnedBy("bob")); !reflect.DeepEqual(got, []string{"1"}) {
		t.Fatalf("bob objects = %v, want [1]", got)
	}
	if got := omap.ObjectsOwnedBy("carol"); len(got) != 0 {
		t.Fatalf("carol objects = %v, want []", got)
	}
}

func TestSameBareIDInDifferentFamiliesIsStoredPerFamily(t *testing.T) {
	// Juice Shop reuses numeric IDs across tables: alice's address 7
	// and bob's basket 7 are different objects and both must be
	// stored, each resolvable within its own endpoint family.
	omap := NewOwnershipMap()
	omap.Register(models.OwnedObject{
		ObjectID:       "7",
		OwnerLabel:     "alice",
		SourceEndpoint: "GET http://127.0.0.1:3000/api/Addresss/7",
		CanaryMarker:   "CANARY-A",
	})
	learned := omap.Observe(getExchange("bob", "http://127.0.0.1:3000/rest/basket/7"))
	if len(learned) != 1 || learned[0].ObjectID != "7" {
		t.Fatalf("learned = %+v, want one object 7", learned)
	}
	if got := omap.OwnerOfAt("7", "GET http://127.0.0.1:3000/api/Addresss/7"); got != "alice" {
		t.Fatalf("owner_of_at address = %q, want alice", got)
	}
	if got := omap.OwnerOfAt("7", "GET http://127.0.0.1:3000/rest/basket/7"); got != "bob" {
		t.Fatalf("owner_of_at basket = %q, want bob", got)
	}
	if got := omap.OwnerOfAt("7", "GET http://127.0.0.1:3000/api/Cards"); got != "" {
		t.Fatalf("owner_of_at cards = %q, want empty", got)
	}
	// Cross-collection reuse is NOT a conflict: each (family, ID)
	// attribution is sound. But the bare ID is ambiguous, and that
	// is reported separately so the Oracle will not use "7" as bare
	// evidence.
	if got := omap.Conflicts(); len(got) != 0 {
		t.Fatalf("conflicts = %v, want []", got)
	}
	want := map[string][][2]string{
		"7": {{"api/Addresss/{id}", "alice"}, {"rest/basket/{id}", "bob"}},
	}
	if got := omap.AmbiguousIDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ambiguous_ids = %v, want %v", got, want)
	}
	if got := len(omap.AllObjects()); got != 2 {
		t.Fatalf("all_objects = %d, want 2", got)
	}
}

func TestSameOwnerSameBareIDTwoFamiliesNoConflict(t *testing.T) {
	omap := NewOwnershipMap()
	omap.Observe(getExchange("alice", "http://127.0.0.1:3000/api/Addresss/7"))
	omap.Observe(getExchange("alice", "http://127.0.0.1:3000/api/Cards/7"))
	if got := omap.Conflicts(); len(got) != 0 {
		t.Fatalf("conflicts = %v, want []", got)
	}
	if got := len(omap.AllObjects()); got != 2 {
		t.Fatalf("all_objects = %d, want 2", got)
	}
	if got := omap.OwnerOf("7"); got != "alice" {
		t.Fatalf("owner_of(7) = %q, want alice", got)
	}
}

func TestCrossCollectionReuseViaObserveIsNotAConflict(t *testing.T) {
	// Small integer IDs recur across unrelated tables (crAPI reuses
	// 0-8 across identity/workshop/community). The same bare ID
	// observed under two identities in different collections
	// resolves per endpoint and is reported as ambiguous, not as a
	// conflict.
	omap := NewOwnershipMap()
	omap.Observe(getExchange("alice", "http://127.0.0.1:8888/workshop/api/shop/orders/5"))
	learned := omap.Observe(getExchange("bob", "http://127.0.0.1:8888/identity/api/v2/vehicle/5"))
	if len(learned) != 1 || learned[0].ObjectID != "5" {
		t.Fatalf("learned = %+v, want one object 5", learned)
	}
	if got := omap.OwnerOfAt("5", "GET http://127.0.0.1:8888/workshop/api/shop/orders/5"); got != "alice" {
		t.Fatalf("owner_of_at orders = %q, want alice", got)
	}
	if got := omap.OwnerOfAt("5", "GET http://127.0.0.1:8888/identity/api/v2/vehicle/5"); got != "bob" {
		t.Fatalf("owner_of_at vehicle = %q, want bob", got)
	}
	if got := omap.Conflicts(); len(got) != 0 {
		t.Fatalf("conflicts = %v, want []", got)
	}
	want := map[string][][2]string{
		"5": {
			{"workshop/api/shop/orders/{id}", "alice"},
			{"identity/api/v2/vehicle/{id}", "bob"},
		},
	}
	if got := omap.AmbiguousIDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ambiguous_ids = %v, want %v", got, want)
	}
}

func TestTrueConflictIsNotReportedAsAmbiguous(t *testing.T) {
	// A same-family double claim is a true conflict; the rejected
	// claim is never stored, so the ID has exactly one stored owner
	// and must not appear in ambiguous_ids().
	omap := NewOwnershipMap()
	omap.Observe(getExchange("alice", "http://127.0.0.1:8888/api/orders/42"))
	omap.Observe(getExchange("bob", "http://127.0.0.1:8888/api/orders/42"))
	want := [][3]string{{"42", "alice", "bob"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
	if got := omap.AmbiguousIDs(); len(got) != 0 {
		t.Fatalf("ambiguous_ids = %v, want {}", got)
	}
	if got := omap.OwnerOfAt("42", "GET http://127.0.0.1:8888/api/orders/42"); got != "alice" {
		t.Fatalf("owner_of_at = %q, want alice", got)
	}
}

func TestAmbiguousIDsExcludesSingleOwnerMultiFamily(t *testing.T) {
	// One identity owning the same bare ID in several families is
	// unambiguous — owner_of works — so it is neither a conflict
	// nor an ambiguous ID.
	omap := NewOwnershipMap()
	omap.Observe(getExchange("alice", "http://127.0.0.1:3000/api/Addresss/7"))
	omap.Observe(getExchange("alice", "http://127.0.0.1:3000/api/Cards/7"))
	if got := omap.Conflicts(); len(got) != 0 {
		t.Fatalf("conflicts = %v, want []", got)
	}
	if got := omap.AmbiguousIDs(); len(got) != 0 {
		t.Fatalf("ambiguous_ids = %v, want {}", got)
	}
	if got := omap.OwnerOf("7"); got != "alice" {
		t.Fatalf("owner_of(7) = %q, want alice", got)
	}
}

func TestAmbiguousIDsListsEveryFamilyPairInFirstSeenOrder(t *testing.T) {
	omap := NewOwnershipMap()
	omap.Observe(getExchange("alice", "http://127.0.0.1:8888/a/things/9"))
	omap.Observe(getExchange("bob", "http://127.0.0.1:8888/b/things/9"))
	omap.Observe(getExchange("alice", "http://127.0.0.1:8888/c/things/9"))
	want := map[string][][2]string{
		"9": {
			{"a/things/{id}", "alice"},
			{"b/things/{id}", "bob"},
			{"c/things/{id}", "alice"},
		},
	}
	if got := omap.AmbiguousIDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ambiguous_ids = %v, want %v", got, want)
	}
	if got := omap.Conflicts(); len(got) != 0 {
		t.Fatalf("conflicts = %v, want []", got)
	}
}

func TestExtractObjectRefsAssignsFamilies(t *testing.T) {
	// Path IDs carry the endpoint family; body IDs carry the
	// endpoint family plus the JSON field path they were found at.
	e := exchange("alice", "GET", "http://127.0.0.1:8888/workshop/api/shop/orders/42",
		"", `{"id": 42, "owner": {"user_id": "u-9"}}`, 200)
	refs := [][2]string{}
	for _, r := range ExtractObjectRefs(e) {
		refs = append(refs, [2]string{r.ObjectID, r.Family})
	}
	want := [][2]string{
		{"42", "workshop/api/shop/orders/{id}"},
		{"42", "workshop/api/shop/orders/{id}#id"},
		{"u-9", "workshop/api/shop/orders/{id}#owner.user_id"},
	}
	if !reflect.DeepEqual(refs, want) {
		t.Fatalf("refs = %v, want %v", refs, want)
	}
	// The bare-ID view is unchanged.
	if got := ExtractObjectIDs(e); !reflect.DeepEqual(got, []string{"42", "u-9"}) {
		t.Fatalf("ids = %v, want [42 u-9]", got)
	}
}

func TestBodyIDsInDifferentFieldsDoNotCollide(t *testing.T) {
	// The lab-map problem: one list response nests several kinds of
	// sub-object IDs. alice's `things.id` 2 and bob's
	// `things.mechanic_id` 2 are different objects; under route-only
	// families they collided in one family and read as a conflict.
	omap := NewOwnershipMap()
	omap.Observe(exchange("alice", "GET", "http://127.0.0.1:8888/api/things",
		"", `{"things": [{"id": 2, "name": "a"}]}`, 200))
	learned := omap.Observe(exchange("bob", "GET", "http://127.0.0.1:8888/api/things",
		"", `{"things": [{"mechanic_id": 2}]}`, 200))
	if len(learned) != 1 || learned[0].ObjectID != "2" {
		t.Fatalf("learned = %+v, want one object 2", learned)
	}
	if got := omap.Conflicts(); len(got) != 0 {
		t.Fatalf("conflicts = %v, want []", got)
	}
	want := map[string][][2]string{
		"2": {
			{"api/things#things.id", "alice"},
			{"api/things#things.mechanic_id", "bob"},
		},
	}
	if got := omap.AmbiguousIDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ambiguous_ids = %v, want %v", got, want)
	}
	if got := len(omap.AllObjects()); got != 2 {
		t.Fatalf("all_objects = %d, want 2", got)
	}
}

func TestNestedIDsInDifferentFieldPathsDoNotCollide(t *testing.T) {
	omap := NewOwnershipMap()
	omap.Observe(exchange("alice", "GET", "http://127.0.0.1:8888/api/rigs",
		"", `{"vehicle": {"id": 3}}`, 200))
	omap.Observe(exchange("bob", "GET", "http://127.0.0.1:8888/api/rigs",
		"", `{"trailer": {"id": 3}}`, 200))
	if got := omap.Conflicts(); len(got) != 0 {
		t.Fatalf("conflicts = %v, want []", got)
	}
	want := map[string][][2]string{
		"3": {
			{"api/rigs#vehicle.id", "alice"},
			{"api/rigs#trailer.id", "bob"},
		},
	}
	if got := omap.AmbiguousIDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ambiguous_ids = %v, want %v", got, want)
	}
}

func TestSameFieldSameIDStillConflicts(t *testing.T) {
	// Per-field families separate kinds, they do not mask a real
	// double claim: the same field path, same ID, two identities is
	// still a true conflict.
	omap := NewOwnershipMap()
	omap.Observe(exchange("alice", "GET", "http://127.0.0.1:8888/api/things",
		"", `{"things": [{"id": 2, "name": "a"}]}`, 200))
	omap.Observe(exchange("bob", "GET", "http://127.0.0.1:8888/api/things",
		"", `{"things": [{"id": 2, "name": "b"}]}`, 200))
	want := [][3]string{{"2", "alice", "bob"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
}

func TestSharedObjectMarkedOnIdenticalGetFetches(t *testing.T) {
	// A public post both identities legitimately read: the conflict
	// is still recorded (first owner wins), but the object is marked
	// shared so evidence logic can exclude it.
	omap := NewOwnershipMap()
	body := `{"id": 5, "title": "hello"}`
	url := "http://127.0.0.1:8888/community/posts/5"
	omap.Observe(exchange("alice", "GET", url, "", body, 200))
	omap.Observe(exchange("bob", "GET", url, "", body, 200))
	want := [][3]string{{"5", "alice", "bob"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
	if !omap.IsShared("5") {
		t.Fatal("is_shared(5) = false, want true")
	}
	if !omap.IsSharedAt("5", "GET "+url) {
		t.Fatal("is_shared(5, endpoint) = false, want true")
	}
	shared := map[string]bool{}
	for _, o := range omap.SharedObjects() {
		shared[o.ObjectID] = true
	}
	if !reflect.DeepEqual(shared, map[string]bool{"5": true}) {
		t.Fatalf("shared_objects = %v, want [5]", omap.SharedObjects())
	}
	// An unrelated endpoint does not see the sharing.
	if omap.IsSharedAt("5", "GET http://127.0.0.1:8888/api/orders/5") {
		t.Fatal("is_shared(5, orders endpoint) = true, want false")
	}
	if omap.IsShared("unknown") {
		t.Fatal("is_shared(unknown) = true, want false")
	}
}

func TestNotSharedWhenGetBodiesDiffer(t *testing.T) {
	// Same route, same ID, but each identity received different
	// content — a per-user representation, not public content.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/community/posts/5"
	omap.Observe(exchange("alice", "GET", url, "", `{"id": 5, "title": "hello"}`, 200))
	omap.Observe(exchange("bob", "GET", url, "",
		`{"id": 5, "title": "hello", "mine": true}`, 200))
	if omap.IsShared("5") {
		t.Fatal("is_shared(5) = true, want false")
	}
	if got := omap.SharedObjects(); len(got) != 0 {
		t.Fatalf("shared_objects = %v, want []", got)
	}
}

func TestNotSharedForSameIdentityPostsOrErrors(t *testing.T) {
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/community/posts/5"
	body := `{"id": 5, "title": "hello"}`
	// One identity fetching twice is not sharing.
	omap.Observe(exchange("alice", "GET", url, "", body, 200))
	omap.Observe(exchange("alice", "GET", url, "", body, 200))
	if omap.IsShared("5") {
		t.Fatal("is_shared(5) = true after same-identity refetch, want false")
	}
	// Identical POST responses are not fetches.
	omap.Observe(exchange("alice", "POST", url, "", body, 200))
	omap.Observe(exchange("bob", "POST", url, "", body, 200))
	if omap.IsShared("5") {
		t.Fatal("is_shared(5) = true after identical POSTs, want false")
	}
	// Identical error bodies are not fetches either.
	omap.Observe(exchange("alice", "GET", url, "", body, 500))
	omap.Observe(exchange("bob", "GET", url, "", body, 500))
	if omap.IsShared("5") {
		t.Fatal("is_shared(5) = true after identical error bodies, want false")
	}
}

func TestSharedObjectInsideDifferingListResponses(t *testing.T) {
	// Public objects are usually seen inside list responses whose
	// whole body differs per identity (different page contents). The
	// object's own JSON slice is what must match: post 9 appears
	// identically in both identities' recent-posts lists, so it is
	// shared even though the two list bodies are not identical.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/community/posts/recent"
	omap.Observe(exchange("alice", "GET", url, "",
		`{"posts": [{"id": 9, "title": "t", "author_id": 3}]}`, 200))
	omap.Observe(exchange("bob", "GET", url, "",
		`{"posts": [{"id": 9, "title": "t", "author_id": 3}, {"id": 10, "title": "u", "author_id": 4}]}`, 200))
	if !omap.IsShared("9") {
		t.Fatal("is_shared(9) = false, want true")
	}
	if omap.IsShared("10") {
		t.Fatal("is_shared(10) = true, want false")
	}
	// The double claims are still recorded conflicts (the post's
	// author_id double-claims too); shared is the separate signal
	// that explains them — the author reference rides inside the
	// identical post slice, so it is marked shared as well.
	want := [][3]string{{"9", "alice", "bob"}, {"3", "alice", "bob"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
	if !omap.IsShared("3") {
		t.Fatal("is_shared(3) = false, want true")
	}
}

func TestSharedWhenListRepresentationsDifferInVolatileFields(t *testing.T) {
	// The crAPI posts/recent case: the same public post appears in
	// both identities' list responses, but the containing objects are
	// not identical — a counter moved and a timestamp differs — so the
	// identical-content rule cannot fire. The core projections agree
	// (volatile fields removed), so the post is marked shared.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/community/posts/recent"
	omap.Observe(exchange("alice", "GET", url, "",
		`{"posts": [{"id": 9, "title": "t", "content": "c", "author_id": 3, "comment_count": 1, "updated_at": "2026-12-01T10:00:00Z"}]}`, 200))
	omap.Observe(exchange("bob", "GET", url, "",
		`{"posts": [{"id": 9, "title": "t", "content": "c", "author_id": 3, "comment_count": 4, "updated_at": "2026-12-03T09:30:00Z"}]}`, 200))
	if !omap.IsShared("9") {
		t.Fatal("is_shared(9) = false, want true")
	}
}

func TestSharedWhenRepresentationsNestDifferently(t *testing.T) {
	// One identity's list nests the author reference as an object;
	// the other's flattens it to `author_id`. Path normalisation
	// lands the nested `author.id` on the same key as the flat
	// `author_id`, so the scalar cores are equal and the post is
	// marked shared.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/community/posts/recent"
	omap.Observe(exchange("alice", "GET", url, "",
		`{"posts": [{"id": 9, "title": "t", "content": "c", "author": {"id": 3}}]}`, 200))
	omap.Observe(exchange("bob", "GET", url, "",
		`{"posts": [{"id": 9, "title": "t", "content": "c", "author_id": 3}]}`, 200))
	if !omap.IsShared("9") {
		t.Fatal("is_shared(9) = false, want true")
	}
}

func TestNotSharedWhenRepresentationStripsAField(t *testing.T) {
	// A thinner representation is NOT sharing evidence: a server
	// that strips a private field (here `owner_email`) when answering
	// a non-owner produces exactly this shape, and marking it shared
	// would reclassify a genuine leak as public content. The cores
	// differ, so no mark — the sample export's policy-violation demo
	// depends on this.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:3000/api/things/42"
	omap.Observe(exchange("alice", "GET", url, "",
		`{"id": 42, "name": "alice-thing", "secret": "a-secret", "owner_email": "alice@example.com"}`, 200))
	omap.Observe(exchange("bob", "GET", url, "",
		`{"id": 42, "name": "alice-thing", "secret": "a-secret"}`, 200))
	if omap.IsShared("42") {
		t.Fatal("is_shared(42) = true, want false")
	}
}

func TestNotSharedWhenCoreFieldsContradict(t *testing.T) {
	// Same ID, same family, but a core scalar differs — genuinely
	// different content per identity, not a representation change.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/community/posts/recent"
	omap.Observe(exchange("alice", "GET", url, "",
		`{"posts": [{"id": 9, "title": "alice draft", "content": "c", "author_id": 3}]}`, 200))
	omap.Observe(exchange("bob", "GET", url, "",
		`{"posts": [{"id": 9, "title": "bob other", "content": "c", "author_id": 3}]}`, 200))
	if omap.IsShared("9") {
		t.Fatal("is_shared(9) = true, want false")
	}
}

func TestNotSharedWhenObjectCoreTooThin(t *testing.T) {
	// An object whose only other scalar is itself an ID field has
	// no core projection: even near-identical slices (differing only
	// in a nested field) must not be marked shared on so little
	// evidence.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/api/things"
	omap.Observe(exchange("alice", "GET", url, "",
		`{"things": [{"id": 5, "owner_id": 7, "meta": {"a": 1}}]}`, 200))
	omap.Observe(exchange("bob", "GET", url, "",
		`{"things": [{"id": 5, "owner_id": 7, "meta": {"a": 2}}]}`, 200))
	if omap.IsShared("5") {
		t.Fatal("is_shared(5) = true, want false")
	}
}

func TestSharedConflictsSplitFromPrivateConflicts(t *testing.T) {
	// One public object (identical fetches by both identities) and
	// one private object (different content per identity) both
	// conflict — the split must label the public one as noise and
	// keep the private one as a target, while Conflicts still
	// returns both.
	omap := NewOwnershipMap()
	publicURL := "http://127.0.0.1:8888/community/posts/5"
	publicBody := `{"id": 5, "title": "hello"}`
	omap.Observe(exchange("alice", "GET", publicURL, "", publicBody, 200))
	omap.Observe(exchange("bob", "GET", publicURL, "", publicBody, 200))
	privateURL := "http://127.0.0.1:8888/api/things/42"
	omap.Observe(exchange("alice", "GET", privateURL, "", `{"id": 42, "name": "alice-thing", "secret": "a-secret"}`, 200))
	omap.Observe(exchange("bob", "GET", privateURL, "", `{"id": 42, "name": "alice-thing", "secret": "a-secret", "owner_email": "alice@example.com"}`, 200))
	if got := omap.Conflicts(); !reflect.DeepEqual(got, [][3]string{{"5", "alice", "bob"}, {"42", "alice", "bob"}}) {
		t.Fatalf("conflicts = %v, want both", got)
	}
	if got := omap.SharedConflicts(); !reflect.DeepEqual(got, [][3]string{{"5", "alice", "bob"}}) {
		t.Fatalf("shared_conflicts = %v, want [[5 alice bob]]", got)
	}
	if got := omap.NonSharedConflicts(); !reflect.DeepEqual(got, [][3]string{{"42", "alice", "bob"}}) {
		t.Fatalf("non_shared_conflicts = %v, want [[42 alice bob]]", got)
	}
}

func TestSharedConflictsEmptyWhenNothingShared(t *testing.T) {
	// Same route and ID, but each identity received different
	// content — a per-user representation, so nothing is shared
	// and the conflict stays a target.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/api/orders/42"
	omap.Observe(exchange("alice", "GET", url, "", `{"id": 42, "total": 10}`, 200))
	omap.Observe(exchange("bob", "GET", url, "", `{"id": 42, "total": 99}`, 200))
	if got := omap.SharedConflicts(); len(got) != 0 {
		t.Fatalf("shared_conflicts = %v, want []", got)
	}
	if got := omap.NonSharedConflicts(); !reflect.DeepEqual(got, [][3]string{{"42", "alice", "bob"}}) {
		t.Fatalf("non_shared_conflicts = %v, want [[42 alice bob]]", got)
	}
}

// benchmarkExchanges is a realistic mid-size recording: 500
// exchanges across two identities, list responses carrying ~20
// objects each, so Observe does real ID extraction work.
func benchmarkExchanges() []models.Exchange {
	exchanges := make([]models.Exchange, 0, 500)
	for i := 0; i < 250; i++ {
		body := `{"things": [`
		for j := 0; j < 20; j++ {
			if j > 0 {
				body += ","
			}
			body += `{"id": ` + strconv.Itoa(i*20+j) + `, "name": "thing", "owner_id": ` + strconv.Itoa(i) + `}`
		}
		body += `]}`
		label := "alice"
		if i%2 == 1 {
			label = "bob"
		}
		exchanges = append(exchanges, exchange(label, "GET",
			"http://127.0.0.1:8888/api/things?page="+strconv.Itoa(i), "", body, 200))
	}
	return exchanges
}

// BenchmarkObserve times a full ownership-map build over a
// realistic recording: the hot path of `analyze`.
func BenchmarkObserve(b *testing.B) {
	exchanges := benchmarkExchanges()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		omap := NewOwnershipMap()
		for _, e := range exchanges {
			omap.Observe(e)
		}
	}
}

// BenchmarkExtractObjectRefs times ID extraction from one
// list response carrying 50 objects.
func BenchmarkExtractObjectRefs(b *testing.B) {
	body := `{"things": [`
	for j := 0; j < 50; j++ {
		if j > 0 {
			body += ","
		}
		body += `{"id": ` + strconv.Itoa(j) + `, "name": "thing", "owner_id": 7}`
	}
	body += `]}`
	e := exchange("alice", "GET", "http://127.0.0.1:8888/api/things", "", body, 200)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ExtractObjectRefs(e)
	}
}
