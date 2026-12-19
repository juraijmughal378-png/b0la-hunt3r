package ownership

import (
	"reflect"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Adversarial hardening, 2026-12-19: owner-label folding,
// shared-downgrade scope, and ID collisions. The downgrade
// direction is the dangerous one — anything that marks a
// private object shared, or files its conflict as shared
// noise, hides a BOLA target — so most cases here try to
// manufacture a shared marking the evidence does not support.

func TestHardening20261219LabelFoldingVariantsAreOneOwner(t *testing.T) {
	// Format characters inside/around the label and any
	// whitespace-separated suffix fold away: these spellings
	// are one identity, so identical fetches under them must
	// neither conflict nor mark the object shared.
	m := NewOwnershipMap()
	url := "https://api.test/notes/7"
	body := `{"id":7,"name":"note","body":"private"}`
	// (A word-joiner spelling like "alice\u2060admin"
	// folds to "aliceadmin" — Cf drops, it does not split —
	// so it is deliberately not in this list.)
	for _, label := range []string{
		"alice",
		"al\u200bice",      // zero-width space inside
		"\ufeffalice",      // BOM prefix
		"alice\u202e",      // bidi override suffix
		"alice\u00a0admin", // NBSP-separated suffix
		"alice\tadmin",     // tab-separated suffix
		"  alice  ",        // padding
	} {
		m.Observe(exchange(label, "GET", url, "", body, 200))
	}
	if got := m.Conflicts(); len(got) != 0 {
		t.Fatalf("folded label variants fabricated conflicts: %v", got)
	}
	if m.IsShared("7") {
		t.Fatal("one identity under folded labels marked object shared")
	}
	if got := m.OwnerOf("7"); got != "alice" {
		t.Fatalf("OwnerOf = %q, want alice", got)
	}
	if got := m.ObjectsOwnedBy("al\u200bice"); len(got) == 0 {
		t.Fatal("ObjectsOwnedBy under folded label found nothing")
	}
	// A label of nothing but format characters is no label.
	m.Observe(exchange("\u200b\ufeff", "GET", "https://api.test/notes/8", "", body, 200))
	if got := m.OwnerOf("8"); got != "" {
		t.Fatalf("format-only label claimed object 8 for %q", got)
	}
	// Register folds the same way Observe does.
	m.Register(models.OwnedObject{
		ObjectID: "9", OwnerLabel: " alice\nplanted",
		SourceEndpoint: "GET https://api.test/notes/9",
	})
	if got := m.OwnerOf("9"); got != "alice" {
		t.Fatalf("registered owner = %q, want alice", got)
	}
}

func TestHardening20261219LabelCaseIsPreserved(t *testing.T) {
	// Documented design: case is preserved, so "Alice" and
	// "alice" are two provisioned identities. Pin it so a
	// future fold is a deliberate, cross-package change
	// (accessmatrix folds labels the same way), not a drift.
	m := NewOwnershipMap()
	url := "https://api.test/notes/7"
	body := `{"id":7,"name":"note","body":"private"}`
	m.Observe(exchange("Alice", "GET", url, "", body, 200))
	m.Observe(exchange("alice", "GET", url, "", body, 200))
	want := [][3]string{{"7", "Alice", "alice"}}
	if got := m.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
}

func TestHardening20261219RequestBodyDoesNotMarkShared(t *testing.T) {
	// Shared means both identities RECEIVED identical
	// content. Identical request bodies prove nothing about
	// what came back — and because request refs precede
	// response refs in extraction, the request slice must
	// not shadow the response slice for the same family.
	m := NewOwnershipMap()
	url := "https://api.test/things"
	req := `{"id":7,"name":"x","kind":"y"}`
	m.Observe(exchange("alice", "GET", url, req, `{"id":7,"secret":"alice"}`, 200))
	m.Observe(exchange("bob", "GET", url, req, `{"id":7,"secret":"bob"}`, 200))
	if m.IsShared("7") {
		t.Fatal("identical request bodies marked private object shared")
	}
	want := [][3]string{{"7", "alice", "bob"}}
	if got := m.NonSharedConflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("non_shared_conflicts = %v, want %v", got, want)
	}
	// Positive control: identical responses still mark it,
	// even with a request body present.
	m2 := NewOwnershipMap()
	resp := `{"id":7,"name":"public","kind":"post"}`
	m2.Observe(exchange("alice", "GET", url, req, resp, 200))
	m2.Observe(exchange("bob", "GET", url, `{"id":7}`, resp, 200))
	if !m2.IsShared("7") {
		t.Fatal("identical responses no longer mark object shared")
	}
}

func TestHardening20261219EarlierSharedFamilyDoesNotHidePrivateConflict(t *testing.T) {
	// The same (ID, owner pair) first conflicts in a shared
	// list family, then in a private detail family with
	// differing content. Conflict deduplication must not
	// file the whole triple as shared noise: a conflict is
	// shared only when every family it was seen in is.
	m := NewOwnershipMap()
	listURL := "https://api.test/community/posts/recent"
	listBody := `{"posts":[{"id":9,"title":"t","content":"c"}]}`
	m.Observe(exchange("alice", "GET", listURL, "", listBody, 200))
	m.Observe(exchange("bob", "GET", listURL, "", listBody, 200))
	if got := m.SharedConflicts(); len(got) != 1 {
		t.Fatalf("shared_conflicts after public list = %v, want 1", got)
	}
	detailURL := "https://api.test/things/9"
	m.Observe(exchange("alice", "GET", detailURL, "", `{"id":9,"secret":"alice"}`, 200))
	m.Observe(exchange("bob", "GET", detailURL, "", `{"id":9,"secret":"bob"}`, 200))
	want := [][3]string{{"9", "alice", "bob"}}
	if got := m.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v (still one deduplicated triple)", got, want)
	}
	if got := m.SharedConflicts(); len(got) != 0 {
		t.Fatalf("shared_conflicts = %v, want [] once a private family conflicts", got)
	}
	if got := m.NonSharedConflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("non_shared_conflicts = %v, want %v", got, want)
	}
	// The list sighting itself stays shared; only the
	// conflict classification widens.
	if !m.IsSharedAt("9", "GET "+listURL) {
		t.Fatal("public list sighting lost its shared marking")
	}
}

func TestHardening20261219CoreLeafCollisionDoesNotMaskSecret(t *testing.T) {
	// Core paths join keys with "_", so a flat "a_b" leaf and
	// a nested a.b leaf land on one path. When they carry
	// different values, the later one must not silently
	// overwrite the earlier secret and let two different
	// private objects compare core-equal.
	for _, tc := range []struct{ name, alice, bob string }{
		{
			"flat secret first",
			`{"items":[{"id":1,"a_b":"alice-secret","a":{"b":"public"},"title":"T"}]}`,
			`{"items":[{"id":1,"a_b":"bob-secret","a":{"b":"public"},"title":"T"}]}`,
		},
		{
			"nested secret first",
			`{"items":[{"id":1,"a":{"b":"alice-secret"},"a_b":"public","title":"T"}]}`,
			`{"items":[{"id":1,"a":{"b":"bob-secret"},"a_b":"public","title":"T"}]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewOwnershipMap()
			m.Observe(exchange("alice", "GET", "https://api.test/items", "", tc.alice, 200))
			m.Observe(exchange("bob", "GET", "https://api.test/items", "", tc.bob, 200))
			if m.IsShared("1") {
				t.Fatal("core path collision masked differing secret; marked shared")
			}
		})
	}
	// Positive control: colliding leaves that agree, with
	// only a volatile field differing, still core-match.
	m := NewOwnershipMap()
	m.Observe(exchange("alice", "GET", "https://api.test/items", "",
		`{"items":[{"id":1,"a_b":"public","a":{"b":"public"},"title":"T","updated_at":"2026-12-01"}]}`, 200))
	m.Observe(exchange("bob", "GET", "https://api.test/items", "",
		`{"items":[{"id":1,"a_b":"public","a":{"b":"public"},"title":"T","updated_at":"2026-12-02"}]}`, 200))
	if !m.IsShared("1") {
		t.Fatal("agreeing collision leaves no longer core-match as shared")
	}
}

func TestHardening20261219EmptyAndIDOnlyContentDoesNotMarkShared(t *testing.T) {
	// Two empty responses are identical, but they carry no
	// object content at all; neither does a list slice that
	// holds only ID fields. Neither may downgrade the
	// object to shared.
	m := NewOwnershipMap()
	url := "https://api.test/notes/7"
	m.Observe(exchange("alice", "GET", url, "", "", 200))
	m.Observe(exchange("bob", "GET", url, "", "  ", 200))
	if m.IsShared("7") {
		t.Fatal("empty responses marked object shared")
	}
	want := [][3]string{{"7", "alice", "bob"}}
	if got := m.NonSharedConflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("non_shared_conflicts = %v, want %v", got, want)
	}

	m2 := NewOwnershipMap()
	listURL := "https://api.test/things"
	idOnly := `{"things":[{"id":7,"owner_id":3}]}`
	m2.Observe(exchange("alice", "GET", listURL, "", idOnly, 200))
	m2.Observe(exchange("bob", "GET", listURL, "", idOnly, 200))
	if m2.IsShared("7") || m2.IsShared("3") {
		t.Fatal("ID-only list slice marked shared")
	}
	// Positive control: one real content field is enough
	// for the identical-slice rule.
	m3 := NewOwnershipMap()
	withTitle := `{"things":[{"id":7,"title":"hello"}]}`
	m3.Observe(exchange("alice", "GET", listURL, "", withTitle, 200))
	m3.Observe(exchange("bob", "GET", listURL, "", withTitle, 200))
	if !m3.IsShared("7") {
		t.Fatal("identical slice with content no longer marks shared")
	}
}

func TestHardening20261219BigAndNegativeIDCollisions(t *testing.T) {
	// Snowflake-scale integer IDs exceed int64; they are
	// still IDs. A JSON body sighting must attribute the
	// same object the path sighting does.
	big := "12345678901234567890"
	m := NewOwnershipMap()
	url := "https://api.test/notes/" + big
	m.Observe(exchange("alice", "GET", url, "", `{"id":`+big+`,"secret":"a"}`, 200))
	m.Observe(exchange("bob", "GET", url, "", `{"id":`+big+`,"secret":"b"}`, 200))
	if got := m.OwnerOf(big); got != "alice" {
		t.Fatalf("OwnerOf(big) = %q, want alice", got)
	}
	if got := len(m.AllObjects()); got != 2 {
		t.Fatalf("all_objects = %d, want 2 (path and #id families)", got)
	}
	want := [][3]string{{big, "alice", "bob"}}
	if got := m.Conflicts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
	if m.IsShared(big) {
		t.Fatal("differing big-ID content marked shared")
	}

	// Negative IDs: body extraction accepts them, so path
	// extraction and canonicalisation must agree — "-05",
	// "-5" are one object, and "-0" is "0".
	m2 := NewOwnershipMap()
	m2.Observe(exchange("alice", "GET", "https://api.test/notes/-5", "", `{"secret":"a"}`, 200))
	m2.Observe(exchange("bob", "GET", "https://api.test/notes/-05", "", `{"secret":"b"}`, 200))
	if got := m2.OwnerOf("-5"); got != "alice" {
		t.Fatalf("OwnerOf(-5) = %q, want alice", got)
	}
	if got := m2.OwnerOfAt("-5", "GET https://api.test/notes/-5"); got != "alice" {
		t.Fatalf("OwnerOfAt(-5) = %q, want alice", got)
	}
	if got := m2.Conflicts(); len(got) != 1 {
		t.Fatalf("-5 vs -05 conflicts = %v, want 1", got)
	}
	m3 := NewOwnershipMap()
	m3.Observe(exchange("alice", "GET", "https://api.test/notes/-0", "", `{"secret":"a"}`, 200))
	m3.Observe(exchange("bob", "GET", "https://api.test/notes/0", "", `{"secret":"b"}`, 200))
	if got := m3.Conflicts(); len(got) != 1 {
		t.Fatalf("-0 vs 0 conflicts = %v, want 1", got)
	}
	// A bare minus or a minus-word segment is not an ID.
	if got := ExtractObjectIDs(exchange("alice", "GET", "https://api.test/notes/-abc", "", "", 200)); len(got) != 0 {
		t.Fatalf("extracted %v from non-ID segment", got)
	}
}
