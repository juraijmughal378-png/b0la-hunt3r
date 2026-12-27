package ownership

import (
	"reflect"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15 daily build. These pin down the
// invariants the Oracle relies on, beyond the case-for-case port
// tests: first-owner-wins against several claimants, when shared
// (public) marking does and does not appear, conflict visibility
// and deduplication, per-field family attribution, and canary
// object attribution through Register.

func TestHardeningFirstOwnerWinsAgainstMultipleClaimants(t *testing.T) {
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/api/orders/42"
	omap.Observe(getExchange("alice", url))
	// Two later claimants, one of them twice, then the owner again:
	// ownership never moves and each rejected claimant is recorded
	// exactly once.
	omap.Observe(getExchange("bob", url))
	omap.Observe(getExchange("carol", url))
	omap.Observe(getExchange("bob", url))
	if learned := omap.Observe(getExchange("alice", url)); len(learned) != 0 {
		t.Fatalf("owner re-observe learned %v, want []", learned)
	}
	if got := omap.OwnerOf("42"); got != "alice" {
		t.Fatalf("owner_of(42) = %q, want alice", got)
	}
	if got := omap.OwnerOfAt("42", "GET "+url); got != "alice" {
		t.Fatalf("owner_of_at(42) = %q, want alice", got)
	}
	want := [][3]string{{"42", "alice", "bob"}, {"42", "alice", "carol"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
	if got := len(omap.AllObjects()); got != 1 {
		t.Fatalf("all_objects = %d, want 1", got)
	}
	for _, label := range []string{"bob", "carol"} {
		if got := omap.ObjectsOwnedBy(label); len(got) != 0 {
			t.Fatalf("objects_owned_by(%s) = %v, want []", label, got)
		}
	}
	if got := omap.AmbiguousIDs(); len(got) != 0 {
		t.Fatalf("ambiguous_ids = %v, want {}", got)
	}
}

func TestHardeningFirstOwnerWinsIsOrderDependent(t *testing.T) {
	// "First" is purely temporal: whoever is seen first owns the
	// object, with no identity privileged over another.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/api/orders/42"
	omap.Observe(getExchange("bob", url))
	omap.Observe(getExchange("alice", url))
	if got := omap.OwnerOf("42"); got != "bob" {
		t.Fatalf("owner_of(42) = %q, want bob", got)
	}
	want := [][3]string{{"42", "bob", "alice"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
}

func TestHardeningSharedMarkingAppearsOnlyAfterSecondIdenticalFetchAndPersists(t *testing.T) {
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/community/posts/5"
	body := `{"title": "hello"}`
	omap.Observe(exchange("alice", "GET", url, "", body, 200))
	if omap.IsShared("5") {
		t.Fatal("is_shared(5) = true after one fetch, want false")
	}
	if got := omap.SharedObjects(); len(got) != 0 {
		t.Fatalf("shared_objects = %v, want []", got)
	}
	omap.Observe(exchange("bob", "GET", url, "", body, 200))
	if !omap.IsShared("5") {
		t.Fatal("is_shared(5) = false after identical second fetch, want true")
	}
	if got := omap.SharedConflicts(); !reflect.DeepEqual(got, [][3]string{{"5", "alice", "bob"}}) {
		t.Fatalf("shared_conflicts = %v, want [[5 alice bob]]", got)
	}
	if got := omap.NonSharedConflicts(); len(got) != 0 {
		t.Fatalf("non_shared_conflicts = %v, want []", got)
	}
	// A later differing fetch by a third identity does not unmark
	// the object: the two identical fetches already proved it is
	// readable by more than its first owner. The third claim is
	// still a visible conflict, classified with the shared ones.
	omap.Observe(exchange("carol", "GET", url, "", `{"title": "other"}`, 200))
	if !omap.IsShared("5") {
		t.Fatal("is_shared(5) = false after differing third fetch, want true")
	}
	want := [][3]string{{"5", "alice", "bob"}, {"5", "alice", "carol"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
	if got := omap.SharedConflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("shared_conflicts = %v, want %v", got, want)
	}
	if got := omap.OwnerOf("5"); got != "alice" {
		t.Fatalf("owner_of(5) = %q, want alice", got)
	}
}

func TestHardeningSharedMarkingStatusBoundaries(t *testing.T) {
	// Only 2xx GETs count as fetches for shared marking, at both
	// ends of the range. Ownership/conflict recording is not
	// status-gated, so every pair still conflicts.
	cases := []struct {
		name       string
		alice, bob int
		shared     bool
	}{
		{"200 and 299", 200, 299, true},
		{"200 and 300", 200, 300, false},
		{"199 and 200", 199, 200, false},
		{"200 and 404", 200, 404, false},
		{"301 and 302", 301, 302, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			omap := NewOwnershipMap()
			url := "http://127.0.0.1:8888/community/posts/5"
			body := `{"title": "hello"}`
			omap.Observe(exchange("alice", "GET", url, "", body, tc.alice))
			omap.Observe(exchange("bob", "GET", url, "", body, tc.bob))
			if got := omap.IsShared("5"); got != tc.shared {
				t.Fatalf("is_shared(5) = %v, want %v", got, tc.shared)
			}
			// Review 2026-12-27: refused/failed touches
			// claim nothing, so no conflict either.
			if tc.alice >= 200 && tc.alice < 300 && tc.bob >= 200 && tc.bob < 300 {
				want := [][3]string{{"5", "alice", "bob"}}
				if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
					t.Fatalf("conflicts = %v, want %v", got, want)
				}
			}
		})
	}
}

func TestHardeningSharedMarkingIsFamilyScopedForBareIDReuse(t *testing.T) {
	// Bare ID 7 is shared as a community post; that must not make
	// the unrelated orders/7 look shared through the scoped query,
	// even though the bare-ID query (documented as untrustworthy
	// for reused IDs) reports it.
	omap := NewOwnershipMap()
	postURL := "http://127.0.0.1:8888/community/posts/7"
	body := `{"title": "hello"}`
	omap.Observe(exchange("alice", "GET", postURL, "", body, 200))
	omap.Observe(exchange("bob", "GET", postURL, "", body, 200))
	if !omap.IsShared("7") {
		t.Fatal("is_shared(7) = false, want true")
	}
	if !omap.IsSharedAt("7", "GET "+postURL) {
		t.Fatal("is_shared_at(7, posts) = false, want true")
	}
	if omap.IsSharedAt("7", "GET http://127.0.0.1:8888/api/orders/7") {
		t.Fatal("is_shared_at(7, orders) = true, want false")
	}
	shared := omap.SharedObjects()
	if len(shared) != 1 || shared[0].SourceEndpoint != "GET "+postURL {
		t.Fatalf("shared_objects = %+v, want only the post", shared)
	}
}

func TestHardeningConflictDedupedAcrossPathAndBodyFamilies(t *testing.T) {
	// One exchange double-claims 42 in two families at once (the
	// path family and the #id body family). That is one conflict,
	// not two, and with differing content it stays non-shared.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/api/orders/42"
	omap.Observe(exchange("alice", "GET", url, "", `{"id": 42, "total": 10}`, 200))
	learned := omap.Observe(exchange("bob", "GET", url, "", `{"id": 42, "total": 99}`, 200))
	if len(learned) != 0 {
		t.Fatalf("learned = %v, want []", learned)
	}
	want := [][3]string{{"42", "alice", "bob"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
	if got := omap.NonSharedConflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("non_shared_conflicts = %v, want %v", got, want)
	}
	if got := len(omap.AllObjects()); got != 2 {
		t.Fatalf("all_objects = %d, want 2 (path and #id families)", got)
	}
	families := omap.Families()
	for _, family := range []string{"api/orders/{id}", "api/orders/{id}#id"} {
		if got := families[family]; !reflect.DeepEqual(got, []string{"42"}) {
			t.Fatalf("families[%q] = %v, want [42]", family, got)
		}
	}
}

func TestHardeningConflictOrderAndReturnedSlicesAreCopies(t *testing.T) {
	omap := NewOwnershipMap()
	for _, id := range []string{"42", "43"} {
		url := "http://127.0.0.1:8888/api/orders/" + id
		omap.Observe(getExchange("alice", url))
		omap.Observe(getExchange("bob", url))
	}
	want := [][3]string{{"42", "alice", "bob"}, {"43", "alice", "bob"}}
	conflicts := omap.Conflicts()
	if !reflect.DeepEqual(conflicts, want) {
		t.Fatalf("conflicts = %v, want %v", conflicts, want)
	}
	// Mutating what the accessors returned must not rewrite the
	// map's own record.
	conflicts[0][1] = "mallory"
	objects := omap.AllObjects()
	objects[0].OwnerLabel = "mallory"
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts after mutation = %v, want %v", got, want)
	}
	if got := omap.OwnerOf("42"); got != "alice" {
		t.Fatalf("owner_of(42) = %q, want alice", got)
	}
}

func TestHardeningFieldFamilyAttribution(t *testing.T) {
	// The same bare ID under three different field paths in one
	// response is three attributions, all to the recording
	// identity: no conflict, and not ambiguous while one identity
	// holds every family.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/api/things"
	learned := omap.Observe(exchange("alice", "GET", url, "",
		`{"things": [{"id": 2, "mechanic_id": 2, "owner_id": 2}]}`, 200))
	if len(learned) != 3 {
		t.Fatalf("learned = %+v, want 3 field-family objects", learned)
	}
	families := omap.Families()
	for _, family := range []string{
		"api/things#things.id",
		"api/things#things.mechanic_id",
		"api/things#things.owner_id",
	} {
		if got := families[family]; !reflect.DeepEqual(got, []string{"2"}) {
			t.Fatalf("families[%q] = %v, want [2]", family, got)
		}
	}
	if got := omap.Conflicts(); len(got) != 0 {
		t.Fatalf("conflicts = %v, want []", got)
	}
	if got := omap.AmbiguousIDs(); len(got) != 0 {
		t.Fatalf("ambiguous_ids = %v, want {}", got)
	}
	// A second identity claiming just one of those field families
	// conflicts in that family only and learns nothing new.
	learned = omap.Observe(exchange("bob", "GET", url, "",
		`{"things": [{"mechanic_id": 2}]}`, 200))
	if len(learned) != 0 {
		t.Fatalf("learned = %v, want []", learned)
	}
	want := [][3]string{{"2", "alice", "bob"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
	if got := len(omap.AllObjects()); got != 3 {
		t.Fatalf("all_objects = %d, want 3", got)
	}
	if got := omap.ObjectsOwnedBy("bob"); len(got) != 0 {
		t.Fatalf("objects_owned_by(bob) = %v, want []", got)
	}
}

func TestHardeningExtractFieldFamilyForms(t *testing.T) {
	// Request-body IDs come before response-body IDs; the same
	// (ID, field family) seen in both is deduplicated. A UUID in a
	// non-ID field is still attributed to that field's family,
	// "ID" counts as an ID field, a float *_id and an
	// empty *_id do not. Wave 52 pin change: camelCase
	// userId now counts too (consistent with secondpath
	// and bulk; camelCase APIs otherwise lose owner
	// attribution entirely).
	e := exchange("alice", "POST", "http://127.0.0.1:8888/api/rentals",
		`{"vehicle_id": 7, "vehicle": {"id": 7}}`,
		`{"vehicle_id": 7, "ref": "`+uuidValue+`", "userId": 9, "ID": 11, "score_id": 1.5, "empty_id": ""}`,
		200)
	refs := [][2]string{}
	for _, r := range ExtractObjectRefs(e) {
		refs = append(refs, [2]string{r.ObjectID, r.Family})
	}
	want := [][2]string{
		{"7", "api/rentals#vehicle_id"},
		{"7", "api/rentals#vehicle.id"},
		{uuidValue, "api/rentals#ref"},
		{"9", "api/rentals#userId"},
		{"11", "api/rentals#ID"},
	}
	if !reflect.DeepEqual(refs, want) {
		t.Fatalf("refs = %v, want %v", refs, want)
	}

	// Every element of one list shares the list's field path, so
	// list items are attributed within a single field family.
	e = exchange("alice", "GET", "http://127.0.0.1:8888/api/things", "",
		`{"items": [{"id": 1}, {"id": 2}]}`, 200)
	refs = refs[:0]
	for _, r := range ExtractObjectRefs(e) {
		refs = append(refs, [2]string{r.ObjectID, r.Family})
	}
	want = [][2]string{
		{"1", "api/things#items.id"},
		{"2", "api/things#items.id"},
	}
	if !reflect.DeepEqual(refs, want) {
		t.Fatalf("list refs = %v, want %v", refs, want)
	}
}

func TestHardeningCanaryAttributionSurvivesForeignFetch(t *testing.T) {
	// A registered canary is attributed to its planter. A foreign
	// identity fetching it records a conflict and learns nothing,
	// but one foreign fetch alone does not mark it shared —
	// Register is not a fetch, so there is no identical-content
	// pair yet. Only when the planter also fetches identical
	// content does shared marking appear, and even then the
	// canary marker and attribution are untouched.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/api/orders/42"
	omap.Register(models.OwnedObject{
		ObjectID:       "42",
		OwnerLabel:     "alice",
		SourceEndpoint: "GET " + url,
		CanaryMarker:   "CANARY-42",
	})
	body := `{"secret": "planted"}`
	if learned := omap.Observe(exchange("bob", "GET", url, "", body, 200)); len(learned) != 0 {
		t.Fatalf("learned = %v, want []", learned)
	}
	want := [][3]string{{"42", "alice", "bob"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
	if omap.IsShared("42") {
		t.Fatal("is_shared(42) = true after one foreign fetch, want false")
	}
	objects := omap.ObjectsOwnedBy("alice")
	if len(objects) != 1 || objects[0].CanaryMarker != "CANARY-42" || !objects[0].HasCanary() {
		t.Fatalf("alice objects = %+v, want the canary with its marker", objects)
	}
	if got := omap.ObjectsOwnedBy("bob"); len(got) != 0 {
		t.Fatalf("objects_owned_by(bob) = %v, want []", got)
	}

	omap.Observe(exchange("alice", "GET", url, "", body, 200))
	if !omap.IsShared("42") {
		t.Fatal("is_shared(42) = false after planter fetched identical content, want true")
	}
	if got := omap.SharedConflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("shared_conflicts = %v, want %v", got, want)
	}
	objects = omap.AllObjects()
	if len(objects) != 1 || objects[0].OwnerLabel != "alice" || objects[0].CanaryMarker != "CANARY-42" {
		t.Fatalf("all_objects = %+v, want alice's canary unchanged", objects)
	}
}

func TestHardeningCanaryReregistrationDoesNotOverwriteFirst(t *testing.T) {
	// First registration wins whole: a same-owner re-register with
	// a different (or no) marker changes nothing and is not a
	// conflict; a foreign re-register conflicts and still changes
	// nothing.
	omap := NewOwnershipMap()
	endpoint := "POST http://127.0.0.1:3000/api/notes"
	omap.Register(models.OwnedObject{
		ObjectID: "note-1", OwnerLabel: "alice",
		SourceEndpoint: endpoint, CanaryMarker: "CANARY-A",
	})
	omap.Register(models.OwnedObject{
		ObjectID: "note-1", OwnerLabel: "alice", SourceEndpoint: endpoint,
	})
	if got := omap.Conflicts(); len(got) != 0 {
		t.Fatalf("conflicts = %v, want []", got)
	}
	omap.Register(models.OwnedObject{
		ObjectID: "note-1", OwnerLabel: "bob",
		SourceEndpoint: endpoint, CanaryMarker: "CANARY-B",
	})
	want := [][3]string{{"note-1", "alice", "bob"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
	objects := omap.AllObjects()
	if len(objects) != 1 || objects[0].OwnerLabel != "alice" || objects[0].CanaryMarker != "CANARY-A" {
		t.Fatalf("all_objects = %+v, want alice's original canary only", objects)
	}
}

func TestHardeningCanarySameBareIDDifferentFamiliesKeepSeparateMarkers(t *testing.T) {
	// Cross-collection reuse applies to canaries too: the same
	// bare ID planted by two identities in different families is
	// two canaries, each keeping its own marker, reported as
	// ambiguous rather than as a conflict.
	omap := NewOwnershipMap()
	omap.Register(models.OwnedObject{
		ObjectID: "7", OwnerLabel: "alice",
		SourceEndpoint: "GET http://127.0.0.1:3000/api/Addresss/7",
		CanaryMarker:   "CANARY-A",
	})
	omap.Register(models.OwnedObject{
		ObjectID: "7", OwnerLabel: "bob",
		SourceEndpoint: "GET http://127.0.0.1:3000/rest/basket/7",
		CanaryMarker:   "CANARY-B",
	})
	if got := omap.Conflicts(); len(got) != 0 {
		t.Fatalf("conflicts = %v, want []", got)
	}
	wantAmbiguous := map[string][][2]string{
		"7": {{"api/Addresss/{id}", "alice"}, {"rest/basket/{id}", "bob"}},
	}
	if got := omap.AmbiguousIDs(); !reflect.DeepEqual(got, wantAmbiguous) {
		t.Fatalf("ambiguous_ids = %v, want %v", got, wantAmbiguous)
	}
	for label, marker := range map[string]string{"alice": "CANARY-A", "bob": "CANARY-B"} {
		objects := omap.ObjectsOwnedBy(label)
		if len(objects) != 1 || objects[0].CanaryMarker != marker {
			t.Fatalf("objects_owned_by(%s) = %+v, want marker %s", label, objects, marker)
		}
	}
	if got := omap.OwnerOfAt("7", "GET http://127.0.0.1:3000/api/Addresss/7"); got != "alice" {
		t.Fatalf("owner_of_at address = %q, want alice", got)
	}
	if got := omap.OwnerOfAt("7", "GET http://127.0.0.1:3000/rest/basket/7"); got != "bob" {
		t.Fatalf("owner_of_at basket = %q, want bob", got)
	}
}

func TestHardeningObservedObjectBlocksLaterCanaryRegistration(t *testing.T) {
	// First-owner-wins cuts both ways: an object already learned
	// from traffic keeps its (marker-less) record when a canary
	// registration for the same (family, ID) arrives later under
	// another identity — the marker is not attached and the
	// attempt is visible as a conflict.
	omap := NewOwnershipMap()
	url := "http://127.0.0.1:8888/api/orders/42"
	omap.Observe(getExchange("alice", url))
	omap.Register(models.OwnedObject{
		ObjectID: "42", OwnerLabel: "bob",
		SourceEndpoint: "GET " + url, CanaryMarker: "CANARY-LATE",
	})
	want := [][3]string{{"42", "alice", "bob"}}
	if got := omap.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
	objects := omap.AllObjects()
	if len(objects) != 1 || objects[0].OwnerLabel != "alice" || objects[0].HasCanary() {
		t.Fatalf("all_objects = %+v, want alice's marker-less object only", objects)
	}
}
