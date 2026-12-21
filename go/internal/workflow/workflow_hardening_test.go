package workflow

import (
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. The base and coverage files
// cover the three verdicts on the happy path; these pin the
// boundaries around them: status and method edges, how
// object identity is (and is not) recognised across URL
// spellings, transition-word matching, aggregation and
// ordering determinism, and Detail rendering. Synthetic
// exchanges only — no lab, no network.
//
// Where current behaviour looks wrong, the test pins it and
// says so in a comment instead of silently endorsing it;
// fixing the behaviour should update the pin deliberately.

func hardeningOnly(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want exactly 1", entries)
	}
	return entries[0]
}

func hardeningFind(t *testing.T, entries []Entry, template string) Entry {
	t.Helper()
	for _, e := range entries {
		if e.Template == template {
			return e
		}
	}
	t.Fatalf("no entry for template %q in %+v", template, entries)
	return Entry{}
}

// Every status class against a single recorded transition.
// Served is exactly 200-299, refused is exactly 401/403/404,
// and everything else is counted in Hits (and in
// DistinctObjects) but in neither bucket.
func TestHardeningStatusBoundaries(t *testing.T) {
	cases := []struct {
		status  int
		served  int
		refused int
		verdict string
	}{
		{-1, 0, 0, VerdictInconclusive},
		{0, 0, 0, VerdictInconclusive},
		{99, 0, 0, VerdictInconclusive},
		{100, 0, 0, VerdictInconclusive},
		{199, 0, 0, VerdictInconclusive},
		{200, 1, 0, VerdictServed},
		{201, 1, 0, VerdictServed},
		{202, 1, 0, VerdictServed},
		{204, 1, 0, VerdictServed},
		{299, 1, 0, VerdictServed},
		{300, 0, 0, VerdictInconclusive},
		{301, 0, 0, VerdictInconclusive},
		{302, 0, 0, VerdictInconclusive},
		{307, 0, 0, VerdictInconclusive},
		{400, 0, 0, VerdictInconclusive},
		{401, 0, 1, VerdictRefusedOnly},
		{403, 0, 1, VerdictRefusedOnly},
		{404, 0, 1, VerdictRefusedOnly},
		{405, 0, 0, VerdictInconclusive},
		{409, 0, 0, VerdictInconclusive},
		{422, 0, 0, VerdictInconclusive},
		{429, 0, 0, VerdictInconclusive},
		{500, 0, 0, VerdictInconclusive},
		{503, 0, 0, VerdictInconclusive},
	}
	for _, tc := range cases {
		entry := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/orders/1001/cancel", tc.status),
		}))
		if entry.Hits != 1 || entry.Served != tc.served || entry.Refused != tc.refused {
			t.Errorf("status %d: hits/served/refused = %d/%d/%d, want 1/%d/%d",
				tc.status, entry.Hits, entry.Served, entry.Refused, tc.served, tc.refused)
		}
		if entry.Verdict != tc.verdict {
			t.Errorf("status %d: verdict = %q, want %q", tc.status, entry.Verdict, tc.verdict)
		}
		// The object is recorded even when the transition
		// was neither served nor refused.
		if entry.DistinctObjects != 1 || entry.CrossObjects != 0 {
			t.Errorf("status %d: objects/crossed = %d/%d, want 1/0",
				tc.status, entry.DistinctObjects, entry.CrossObjects)
		}
		if tc.served == 1 {
			if !reflect.DeepEqual(entry.ServedBy, []string{"alice"}) {
				t.Errorf("status %d: ServedBy = %v, want [alice]", tc.status, entry.ServedBy)
			}
		} else if entry.ServedBy != nil {
			t.Errorf("status %d: ServedBy = %v, want nil", tc.status, entry.ServedBy)
		}
	}
}

// KNOWN BUG, pinned: the package doc defines
// transition_refused_only as "every recorded transition was
// refused (401/403/404)", but the verdict switch defaults to
// it whenever nothing was served. A template whose only
// recordings are 500s (or redirects, 400s, 429s) is labelled
// refused-only with Refused == 0, and a 403+500 mix is
// labelled refused-only even though not every hit was a
// refusal. The CLI inventory prints this verdict and counts
// it, so an erroring endpoint reads as a safely-refusing
// one. Signals ignores the verdict, so no signal is raised
// either way.
func TestHardeningErrorOnlyIsInconclusiveNotRefused(t *testing.T) {
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 500),
		ex("bob", "POST", "http://lab/orders/1001/cancel", 503),
	}))
	if entry.Verdict != VerdictInconclusive || entry.Refused != 0 || entry.Served != 0 {
		t.Fatalf("500-only entry = %+v, want inconclusive with 0 refused", entry)
	}
	mixed := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 403),
		ex("alice", "POST", "http://lab/orders/1001/cancel", 500),
	}))
	if mixed.Verdict != VerdictInconclusive || mixed.Hits != 2 || mixed.Refused != 1 {
		t.Fatalf("403+500 entry = %+v, want inconclusive with 1 of 2 refused", mixed)
	}
}

// Only POST/PUT/PATCH/DELETE are state-changing. Case and
// surrounding whitespace are normalised (wave 62: padding
// is recording noise, not a different verb); internal junk
// is not.
func TestHardeningMethodBoundaries(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "post", "Put", "pAtCh", "delete", " POST", "POST ", "POST\n"} {
		entries := Analyze([]models.Exchange{
			ex("alice", method, "http://lab/orders/1001/cancel", 200),
		})
		if len(entries) != 1 {
			t.Errorf("method %q: entries = %+v, want 1", method, entries)
		}
	}
	for _, method := range []string{"GET", "HEAD", "OPTIONS", "TRACE", "CONNECT", "PURGE", "", "PO ST", "POST\nFAKE", "POSTS"} {
		entries := Analyze([]models.Exchange{
			ex("alice", method, "http://lab/orders/1001/cancel", 200),
		})
		if len(entries) != 0 {
			t.Errorf("method %q: entries = %+v, want none", method, entries)
		}
	}
	// All four state-changing methods aggregate onto one
	// template: the method is not part of the template, so
	// a PUT cancel and a POST cancel are the same entry and
	// can cross identities between them.
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "PUT", "http://lab/orders/1001/cancel", 200),
		ex("alice", "PATCH", "http://lab/orders/1001/cancel", 204),
		ex("alice", "DELETE", "http://lab/orders/1001/cancel", 403),
	}))
	if entry.Hits != 4 || entry.Served != 3 || entry.Refused != 1 ||
		entry.Verdict != VerdictCrossServed || entry.CrossObjects != 1 {
		t.Fatalf("mixed-method entry = %+v", entry)
	}
}

// Cross counting: duplicates and extra identities inflate
// Hits/Served, never CrossObjects; ServedBy is deduplicated
// and sorted regardless of recording order.
func TestHardeningCrossCounting(t *testing.T) {
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("carol", "POST", "http://lab/orders/1001/cancel", 200),
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/orders/1001/cancel", 200),
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("dave", "POST", "http://lab/orders/1001/cancel", 403),
		ex("alice", "POST", "http://lab/orders/1002/cancel", 200),
		ex("bob", "POST", "http://lab/orders/1002/cancel", 200),
		ex("alice", "POST", "http://lab/orders/1003/cancel", 200),
	}))
	if entry.Hits != 9 || entry.Served != 8 || entry.Refused != 1 {
		t.Fatalf("hits/served/refused = %d/%d/%d, want 9/8/1", entry.Hits, entry.Served, entry.Refused)
	}
	if entry.DistinctObjects != 3 || entry.CrossObjects != 2 {
		t.Fatalf("objects/crossed = %d/%d, want 3/2", entry.DistinctObjects, entry.CrossObjects)
	}
	if !reflect.DeepEqual(entry.ServedBy, []string{"alice", "bob", "carol"}) {
		t.Fatalf("ServedBy = %v, want sorted [alice bob carol] (dave refused, not served)", entry.ServedBy)
	}
	if entry.Verdict != VerdictCrossServed {
		t.Fatalf("verdict = %q", entry.Verdict)
	}
	// Same identity repeatedly is never a cross, however
	// many hits.
	solo := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
	}))
	if solo.CrossObjects != 0 || solo.Verdict != VerdictServed || solo.Served != 3 {
		t.Fatalf("solo entry = %+v", solo)
	}
}

// Identity labels are whitespace-normalised (wave 62):
// padding variants of one label are one identity, and an
// empty label is an unknown identity that cannot prove a
// cross and is not listed in ServedBy. Case variants still
// count as different identities. This replaces the old
// byte-exact pin, under which " alice" next to "alice" (or
// an unlabelled recording next to a labelled one)
// manufactured a cross-identity signal.
func TestHardeningIdentityLabelsComparedExactly(t *testing.T) {
	for _, pair := range [][2]string{
		{"alice", ""},
		{"alice", " alice"},
		{"alice", "alice "},
	} {
		entry := hardeningOnly(t, Analyze([]models.Exchange{
			ex(pair[0], "POST", "http://lab/orders/1001/cancel", 200),
			ex(pair[1], "POST", "http://lab/orders/1001/cancel", 200),
		}))
		if entry.CrossObjects != 0 || entry.Verdict != VerdictServed ||
			!reflect.DeepEqual(entry.ServedBy, []string{"alice"}) {
			t.Errorf("identities %q/%q: entry = %+v, want no cross, ServedBy [alice]", pair[0], pair[1], entry)
		}
	}
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("Alice", "POST", "http://lab/orders/1001/cancel", 200),
	}))
	if entry.CrossObjects != 1 || entry.Verdict != VerdictCrossServed {
		t.Fatalf("case-variant identities = %+v, want cross", entry)
	}
	// Two unlabelled recordings: served, nobody listed, no
	// cross.
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("", "POST", "http://lab/orders/1001/cancel", 200),
		ex("", "POST", "http://lab/orders/1001/cancel", 200),
	}))
	if entry.CrossObjects != 0 || entry.Served != 2 || len(entry.ServedBy) != 0 {
		t.Fatalf("unlabelled pair = %+v", entry)
	}
}

// A transition with no object ID in the path can be served
// to many identities without ever crossing: there is no
// object to cross. The query string and fragment are not
// consulted for either the object or the transition.
func TestHardeningNoObjectNoCross(t *testing.T) {
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/cancel", 200),
		ex("bob", "POST", "http://lab/orders/cancel", 200),
		ex("alice", "POST", "http://lab/orders/cancel?id=1001", 200),
		ex("bob", "POST", "http://lab/orders/cancel?id=1001", 200),
	}))
	if entry.Template != "/orders/cancel" || entry.DistinctObjects != 0 ||
		entry.CrossObjects != 0 || entry.Verdict != VerdictServed {
		t.Fatalf("objectless entry = %+v", entry)
	}
	for _, rawURL := range []string{
		"http://lab/orders/1001?action=cancel",
		"http://lab/orders/1001#cancel",
		"http://lab/orders?next=/orders/1001/cancel",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "POST", rawURL, 200)}); len(entries) != 0 {
			t.Errorf("url %q: entries = %+v, want none (query/fragment not scanned)", rawURL, entries)
		}
	}
}

// Object identity across URL spellings. Percent-encoded
// digits and letters decode before matching, so those
// spellings merge; case variants of hex IDs and of the
// transition word do not.
func TestHardeningObjectIdentitySpellings(t *testing.T) {
	// Percent-encoded object ID and transition merge with
	// the plain spelling and cross.
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/orders/%31%30%30%31/%63ancel", 200),
	}))
	if entry.CrossObjects != 1 || entry.DistinctObjects != 1 {
		t.Fatalf("percent-encoded spelling = %+v, want one crossed object", entry)
	}
	// An encoded slash decodes into a real separator, so a
	// single recorded segment "1001%2Fcancel" is read as
	// object + transition. Pinned: whether the server also
	// splits there is unknowable from the recording.
	template, transition, objectID := parsePath("http://lab/orders/1001%2Fcancel")
	if template != "/orders/{id}/cancel" || transition != "cancel" || objectID != "1001" {
		t.Fatalf("encoded-slash parse = (%q, %q, %q)", template, transition, objectID)
	}
	// Leading zeros make a different object key: 001 and 1
	// never cross, even if the server treats them as one.
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/001/cancel", 200),
		ex("bob", "POST", "http://lab/orders/1/cancel", 200),
	}))
	if entry.DistinctObjects != 2 || entry.CrossObjects != 0 {
		t.Fatalf("leading-zero entry = %+v, want 2 objects, no cross", entry)
	}
	// UUIDs and 24-hex ObjectIds are case-insensitive
	// identifiers, so the object key canonicalises them to
	// lower case (wave 62; previously the raw segment made
	// the two spellings two objects and missed the cross).
	for _, pair := range [][2]string{
		{"550E8400-E29B-41D4-A716-446655440000", "550e8400-e29b-41d4-a716-446655440000"},
		{"507F1F77BCF86CD799439011", "507f1f77bcf86cd799439011"},
	} {
		entry = hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/orders/"+pair[0]+"/cancel", 200),
			ex("bob", "POST", "http://lab/orders/"+pair[1]+"/cancel", 200),
		}))
		if entry.DistinctObjects != 1 || entry.CrossObjects != 1 || entry.Verdict != VerdictCrossServed {
			t.Errorf("hex case pair %q/%q: entry = %+v, want 1 crossed object",
				pair[0], pair[1], entry)
		}
	}
	// The transition word matches case-insensitively and
	// canonicalises to lower case in the template (wave
	// 62), so CANCEL and cancel are one entry and the same
	// object served under both spellings crosses. Resource
	// segment case is still preserved.
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/orders/1001/CANCEL", 200),
	}))
	if entry.Template != "/orders/{id}/cancel" || entry.CrossObjects != 1 ||
		entry.Verdict != VerdictCrossServed {
		t.Fatalf("case-variant entry = %+v, want merged cross", entry)
	}
	if !reflect.DeepEqual(entry.Transitions, []string{"cancel"}) {
		t.Fatalf("case-variant transitions = %v, want [cancel]", entry.Transitions)
	}
}

// Scope (wave 62): grouping is by (host, template) and
// ancestor ID segments scope the object key, so neither a
// cross-host nor a cross-tenant ID collision fabricates a
// cross. This replaces the path-only pin under which both
// shapes merged into one crossed object. The template
// itself stays path-only; Entry.Host carries the host.
func TestHardeningScopeInvisibleToTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/orders/1001/cancel", 200),
		ex("bob", "POST", "http://other.example.test:8443/orders/1001/cancel", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-host entries = %+v, want 2 separate", entries)
	}
	for _, e := range entries {
		if e.Template != "/orders/{id}/cancel" || e.CrossObjects != 0 || e.Hits != 1 {
			t.Fatalf("cross-host entry = %+v, want no cross", e)
		}
	}
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/tenants/111/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/tenants/222/orders/1001/cancel", 200),
	}))
	if entry.Template != "/tenants/{id}/orders/{id}/cancel" ||
		entry.DistinctObjects != 2 || entry.CrossObjects != 0 {
		t.Fatalf("cross-tenant entry = %+v, want 2 objects, no cross", entry)
	}
	// The object key joins every ID segment in path order,
	// including one after the transition word.
	if _, _, objectID := parsePath("http://lab/users/7/orders/1001/cancel"); objectID != "7/1001" {
		t.Fatalf("nested objectID = %q, want 7/1001", objectID)
	}
	if _, _, objectID := parsePath("http://lab/orders/1001/cancel/2002"); objectID != "1001/2002" {
		t.Fatalf("trailing objectID = %q, want 1001/2002", objectID)
	}
}

// ID-segment recognition boundaries, directly on parsePath:
// what folds to {id}, what folds to {redacted}, and what is
// kept verbatim in the template (and therefore splits per
// object and prints the value).
func TestHardeningIDSegmentBoundaries(t *testing.T) {
	cases := []struct {
		segment  string
		template string
		objectID string
	}{
		{"0", "/orders/{id}/cancel", "0"},
		{"007", "/orders/{id}/cancel", "007"},
		{"12345678901234567890", "/orders/{id}/cancel", "12345678901234567890"},
		{"550E8400-E29B-41D4-A716-446655440000", "/orders/{id}/cancel", "550e8400-e29b-41d4-a716-446655440000"},   // key canonicalised
		{"507f1f77bcf86cd799439011", "/orders/{id}/cancel", "507f1f77bcf86cd799439011"},                           // 24-hex ObjectId
		{"507f1f77bcf86cd79943901", "/orders/{id}/cancel", "507f1f77bcf86cd79943901"},                             // 23 hex: opaque rule
		{"a1b2c3d4e5f6g7h8i9j0k1l2", "/orders/{id}/cancel", "a1b2c3d4e5f6g7h8i9j0k1l2"},                           // 24 mixed, non-hex
		{"a1b2c3d4", "/orders/{id}/cancel", "a1b2c3d4"},                                                           // opaque floor: 8 mixed
		{"version2", "/orders/{id}/cancel", "version2"},                                                           // route word, 8 mixed: folds
		{"oauth2callback", "/orders/{id}/cancel", "oauth2callback"},                                               // route word: folds
		{"abc123", "/orders/abc123/cancel", ""},                                                                   // 6 mixed: kept verbatim
		{"a1b2c34", "/orders/a1b2c34/cancel", ""},                                                                 // 7 mixed: kept verbatim
		{"abcdefghij", "/orders/abcdefghij/cancel", ""},                                                           // letters only: kept
		{"my-secret-order", "/orders/my-secret-order/cancel", ""},                                                 // slug: kept verbatim
		{"alice", "/orders/alice/cancel", ""},                                                                     // username-shaped: kept
		{"v1", "/orders/v1/cancel", ""},                                                                           // version segment: kept
		{"{550e8400-e29b-41d4-a716-446655440000}", "/orders/{id}/cancel", "550e8400-e29b-41d4-a716-446655440000"}, // braced UUID folds (2026-12-19)
		{"alice@example.test", "/orders/{redacted}/cancel", ""},                                                   // email: redacted, not an object
	}
	for _, tc := range cases {
		template, transition, objectID := parsePath("http://lab/orders/" + tc.segment + "/cancel")
		if template != tc.template || transition != "cancel" || objectID != tc.objectID {
			t.Errorf("segment %q: parse = (%q, %q, %q), want (%q, cancel, %q)",
				tc.segment, template, transition, objectID, tc.template, tc.objectID)
		}
	}
	// A kept-verbatim slug splits one route into one entry
	// per object, so a cross on slug-addressed objects is
	// structurally invisible — and the slug itself prints
	// in the template. Pinned limitation.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/my-secret-order/cancel", 200),
		ex("bob", "POST", "http://lab/orders/my-secret-order/cancel", 200),
	})
	entry := hardeningOnly(t, entries)
	if entry.Template != "/orders/my-secret-order/cancel" || entry.CrossObjects != 0 ||
		entry.DistinctObjects != 0 || entry.Verdict != VerdictServed {
		t.Fatalf("slug entry = %+v, want verbatim slug, no object, no cross (pinned)", entry)
	}
}

// Transition-word matching: whole hyphen/underscore parts
// only, first match wins, anywhere in the path.
func TestHardeningTransitionMatching(t *testing.T) {
	matched := []struct{ path, transition string }{
		{"/orders/1001/cancel", "cancel"},
		{"/orders/1001/Cancel", "cancel"},
		{"/orders/1001/force-cancel", "cancel"},
		{"/orders/1001/cancel-now", "cancel"},
		{"/orders/1001/cancel_order", "cancel"},
		{"/orders/1001/--cancel--", "cancel"},
		{"/orders/1001/pre-cancel", "cancel"},
		{"/cancel/orders/1001", "cancel"},          // noun position still matches
		{"/orders/1001/cancel-reason", "cancel"},   // sub-resource still matches
		{"/verify/orders/1001/cancel", "verify"},   // first word in path wins
		{"/orders/1001/approve/cancel", "approve"}, // first segment wins
		{"/orders/1001/cancel-approve", "cancel"},  // first part wins
		{"/orders/1001/approve-cancel", "approve"},
		{"/orders/1001/cancel;jsessionid=ABC123456", "cancel"}, // matrix param stripped (wave 62)
	}
	for _, tc := range matched {
		if _, transition, _ := parsePath("http://lab" + tc.path); transition != tc.transition {
			t.Errorf("path %q: transition = %q, want %q", tc.path, transition, tc.transition)
		}
	}
	unmatched := []string{
		"/orders/1001/cancellation",
		"/orders/1001/cancelled",
		"/orders/1001/cancels",
		"/orders/1001/cancel2",
		"/orders/1001/2cancel",
		"/orders/1001/cancel.json", // extension suffix defeats the match
		"/orders/1001/cancel.html",
		"/orders/1001/cancel%20now", // encoded space is not a separator
		"/orders/1001/items",
	}
	for _, path := range unmatched {
		if _, transition, _ := parsePath("http://lab" + path); transition != "" {
			t.Errorf("path %q: transition = %q, want none", path, transition)
		}
		if entries := Analyze([]models.Exchange{ex("alice", "POST", "http://lab"+path, 200)}); len(entries) != 0 {
			t.Errorf("path %q: entries = %+v, want none", path, entries)
		}
	}
	// Only the first transition is recorded even when a
	// second one is present in the same route.
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/approve/cancel", 200),
	}))
	if !reflect.DeepEqual(entry.Transitions, []string{"approve"}) {
		t.Fatalf("Transitions = %v, want only [approve]", entry.Transitions)
	}
}

// The vocabulary itself: every listed word is reachable,
// lowercase, alphabetic, and never mistaken for an ID
// segment; common transition words outside the list are
// missed entirely (pinned gap, extend deliberately).
func TestHardeningTransitionVocabulary(t *testing.T) {
	if len(Transitions) != 41 {
		t.Fatalf("len(Transitions) = %d, want 41 (update this pin when extending)", len(Transitions))
	}
	for word, ok := range Transitions {
		if !ok {
			t.Errorf("Transitions[%q] = false, want true", word)
		}
		if word != strings.ToLower(word) || strings.Trim(word, "abcdefghijklmnopqrstuvwxyz") != "" {
			t.Errorf("transition word %q is not plain lowercase alpha", word)
		}
		if isIDSegment(word) {
			t.Errorf("transition word %q is also an ID segment", word)
		}
		template, transition, _ := parsePath("http://lab/orders/1001/" + word)
		if transition != word || template != "/orders/{id}/"+word {
			t.Errorf("word %q: parse = (%q, %q)", word, template, transition)
		}
		if _, upper, _ := parsePath("http://lab/orders/1001/" + strings.ToUpper(word)); upper != word {
			t.Errorf("word %q upper-case: transition = %q", word, upper)
		}
	}
	for _, missing := range []string{"pause", "resume", "start", "stop", "reset", "block", "charge", "finalize"} {
		if Transitions[missing] {
			t.Errorf("%q joined the vocabulary; update the pinned-gap list", missing)
		}
		if entries := Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/orders/1001/"+missing, 200),
		}); len(entries) != 0 {
			t.Errorf("missing word %q: entries = %+v, want none (pinned gap)", missing, entries)
		}
	}
}

// URL shapes: relative and scheme-relative URLs work,
// redundant slashes collapse, dot segments do not, and
// junk URLs are ignored rather than panicking.
func TestHardeningURLShapes(t *testing.T) {
	// Absolute spellings on one host merge (redundant
	// slashes, trailing slash, scheme-relative); a relative
	// URL has an unknown host and groups separately (wave
	// 62), so it cannot fabricate a cross with a known host.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab//orders//1001//cancel/", 200),
		ex("carol", "POST", "orders/1001/cancel", 200),
		ex("dave", "POST", "//lab/orders/1001/cancel", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("merged-spelling entries = %+v, want lab + unknown-host", entries)
	}
	// Both entries share the template; the lab one is the
	// crossed entry with 3 hits, the relative one stands
	// alone with 1.
	var labEntry, relEntry *Entry
	for i := range entries {
		if entries[i].Host == "lab" {
			labEntry = &entries[i]
		} else {
			relEntry = &entries[i]
		}
	}
	if labEntry == nil || relEntry == nil || labEntry.Hits != 3 ||
		labEntry.CrossObjects != 1 || len(labEntry.ServedBy) != 3 ||
		relEntry.Hits != 1 || relEntry.CrossObjects != 0 {
		t.Fatalf("merged-spelling entries = %+v", entries)
	}
	// Dot segments are kept verbatim, so the same route
	// spelled with ./ or ../ splits into separate entries
	// and never crosses the plain spelling. Pinned.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/orders/./1001/cancel", 200),
		ex("carol", "POST", "http://lab/orders/../orders/1001/cancel", 200),
	})
	if len(entries) != 3 {
		t.Fatalf("dot-segment entries = %+v, want 3 separate", entries)
	}
	for _, e := range entries {
		if e.CrossObjects != 0 {
			t.Fatalf("dot-segment entry crossed: %+v (pinned split)", e)
		}
	}
	hardeningFind(t, entries, "/orders/./{id}/cancel")
	hardeningFind(t, entries, "/orders/../orders/{id}/cancel")

	for _, rawURL := range []string{
		"", "/", "http://lab", "http://lab/", "http://lab?x=cancel",
		"://bad url", "http://lab/orders/%zz/cancel", "mailto:someone@example.test",
		"http://lab/orders/1001",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "POST", rawURL, 200)}); len(entries) != 0 {
			t.Errorf("url %q: entries = %+v, want none", rawURL, entries)
		}
	}
	// A bare transition word as the whole path is a route.
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/cancel", 200),
	}))
	if entry.Template != "/cancel" || entry.DistinctObjects != 0 {
		t.Fatalf("bare-transition entry = %+v", entry)
	}
}

// Nothing secret reaches the template or Detail: userinfo,
// query and fragment values stay out. The host names the
// entry in Detail only (wave 62 grouping), never the
// template. A decoded control character inside a kept
// segment renders as a %XX escape, so Detail stays one
// line (wave 62; previously the raw newline was carried).
func TestHardeningTemplateAndDetailHygiene(t *testing.T) {
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://user:placeholder@api.example.test/orders/1001/cancel?next=queryvalue123#fragmentvalue123", 200),
	}))
	for _, leaked := range []string{"placeholder", "queryvalue123", "fragmentvalue123", "1001"} {
		if strings.Contains(entry.Template, leaked) || strings.Contains(entry.Detail(), leaked) {
			t.Errorf("%q leaked into template %q / detail %q", leaked, entry.Template, entry.Detail())
		}
	}
	if strings.Contains(entry.Template, "api.example.test") ||
		!strings.Contains(entry.Detail(), "api.example.test/orders/{id}/cancel") {
		t.Errorf("host must name the entry in Detail only: template %q detail %q",
			entry.Template, entry.Detail())
	}
	// Object values of every ID shape stay out of Detail.
	for _, object := range []string{
		"550e8400-e29b-41d4-a716-446655440000",
		"507f1f77bcf86cd799439011",
		"a1b2c3d4e5f6g7h8",
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/orders/"+object+"/cancel", 200),
			ex("bob", "POST", "http://lab/orders/"+object+"/cancel", 200),
		}))
		if strings.Contains(e.Template, object) || strings.Contains(e.Detail(), object) {
			t.Errorf("object %q leaked into template %q / detail %q", object, e.Template, e.Detail())
		}
	}
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/foo%0abar/orders/1001/cancel", 200),
	}))
	if strings.Contains(entry.Template, "\n") || strings.Contains(entry.Detail(), "\n") ||
		!strings.Contains(entry.Template, "foo%0abar") {
		t.Fatalf("newline segment: template %q detail %q, want %%0a escape, no raw newline",
			entry.Template, entry.Detail())
	}
}

// Ordering is severity first, then template, for every
// verdict class, and is independent of recording order and
// of map iteration.
func TestHardeningDeterministicOrdering(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "POST", "http://lab/zeta/1/cancel", 403),   // refused
		ex("alice", "POST", "http://lab/alpha/1/cancel", 403),  // refused
		ex("alice", "POST", "http://lab/zeta/1/approve", 200),  // served
		ex("alice", "POST", "http://lab/alpha/1/approve", 200), // served
		ex("alice", "POST", "http://lab/zeta/1/refund", 200),   // cross
		ex("bob", "POST", "http://lab/zeta/1/refund", 200),
		ex("alice", "POST", "http://lab/alpha/1/refund", 200), // cross
		ex("bob", "POST", "http://lab/alpha/1/refund", 200),
	}
	wantTemplates := []string{
		"/alpha/{id}/refund", "/zeta/{id}/refund",
		"/alpha/{id}/approve", "/zeta/{id}/approve",
		"/alpha/{id}/cancel", "/zeta/{id}/cancel",
	}
	wantVerdicts := []string{
		VerdictCrossServed, VerdictCrossServed,
		VerdictServed, VerdictServed,
		VerdictRefusedOnly, VerdictRefusedOnly,
	}
	first := Analyze(exchanges)
	if len(first) != len(wantTemplates) {
		t.Fatalf("entries = %+v", first)
	}
	for i := range wantTemplates {
		if first[i].Template != wantTemplates[i] || first[i].Verdict != wantVerdicts[i] {
			t.Fatalf("entry %d = %q/%q, want %q/%q", i,
				first[i].Template, first[i].Verdict, wantTemplates[i], wantVerdicts[i])
		}
	}
	reversed := make([]models.Exchange, len(exchanges))
	for i, e := range exchanges {
		reversed[len(exchanges)-1-i] = e
	}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reversed input changed output:\n got %+v\nwant %+v", got, first)
	}
	for run := 0; run < 25; run++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d changed output (map-order leak): %+v", run, got)
		}
	}
}

// Analyze is pure: the input slice and the vocabulary are
// untouched, empty input yields a non-nil empty result, and
// mutating a returned entry does not poison later calls.
func TestHardeningPurity(t *testing.T) {
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("Analyze(nil) = %#v, want non-nil empty", got)
	}
	if got := Analyze([]models.Exchange{}); got == nil || len(got) != 0 {
		t.Fatalf("Analyze(empty) = %#v, want non-nil empty", got)
	}
	exchanges := []models.Exchange{
		ex("bob", "POST", "http://lab/orders/1001/cancel", 200),
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
	}
	snapshot := append([]models.Exchange(nil), exchanges...)
	vocabBefore := len(Transitions)
	first := Analyze(exchanges)
	if !reflect.DeepEqual(exchanges, snapshot) {
		t.Fatalf("input mutated: %+v", exchanges)
	}
	if len(Transitions) != vocabBefore {
		t.Fatalf("vocabulary size changed: %d -> %d", vocabBefore, len(Transitions))
	}
	first[0].Transitions[0] = "tampered"
	first[0].ServedBy[0] = "tampered"
	second := Analyze(exchanges)
	if second[0].Transitions[0] != "cancel" || second[0].ServedBy[0] != "alice" {
		t.Fatalf("returned-slice mutation poisoned later call: %+v", second[0])
	}
}

// Concurrent Analyze calls over shared input agree; the
// package-level vocabulary is only read.
func TestHardeningConcurrentAnalyze(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/orders/1001/cancel", 200),
		ex("alice", "POST", "http://lab/invoices/55/refund", 403),
	}
	want := Analyze(exchanges)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for run := 0; run < 25; run++ {
				if got := Analyze(exchanges); !reflect.DeepEqual(got, want) {
					t.Errorf("concurrent Analyze = %+v, want %+v", got, want)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// Detail rendering edges: zero value, format verbs in the
// data, negative counts, and raw identity labels.
func TestHardeningDetailEdges(t *testing.T) {
	zero := Entry{}.Detail()
	// Wave 33: empty lists render "none", never a blank.
	wantZero := " (none): 0 hit(s), 0 served to none, 0 refused, 0 distinct object(s), " +
		"0 crossed identities — a shared workspace looks identical, so ownership decides"
	if zero != wantZero {
		t.Fatalf("zero Detail = %q, want %q", zero, wantZero)
	}
	verbs := Entry{
		Template: "/orders/%s/%d/cancel", Transitions: []string{"cancel"},
		Hits: 1, Served: 1, ServedBy: []string{"%v%n"},
		DistinctObjects: 1,
	}.Detail()
	if !strings.Contains(verbs, "/orders/%s/%d/cancel") || !strings.Contains(verbs, "served to %v%n") {
		t.Fatalf("format verbs not literal in Detail: %q", verbs)
	}
	negative := Entry{Template: "/x/cancel", Transitions: []string{"cancel"}, Hits: -3, Served: -1}.Detail()
	if !strings.Contains(negative, "-3 hit(s)") || !strings.Contains(negative, "-1 served") {
		t.Fatalf("negative counts not rendered as-is: %q", negative)
	}
	// Identity labels are normalised (wave 62): a comma in
	// a label cannot forge extra names in the comma-joined
	// list, and a newline cannot inject a Detail line.
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice,bob", "POST", "http://lab/orders/1001/cancel", 200),
	}))
	if !strings.Contains(entry.Detail(), "served to alice bob") ||
		!reflect.DeepEqual(entry.ServedBy, []string{"alice bob"}) {
		t.Fatalf("comma label Detail = %q ServedBy = %v", entry.Detail(), entry.ServedBy)
	}
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice\nforged line", "POST", "http://lab/orders/1001/cancel", 200),
	}))
	if strings.Contains(entry.Detail(), "\n") ||
		!strings.Contains(entry.Detail(), "served to alice forged line") {
		t.Fatalf("newline label Detail = %q, want collapsed onto one line", entry.Detail())
	}
	// Refused-only Detail renders the empty served-to list
	// as "none" (wave 33) rather than a blank.
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/invoices/55/refund", 403),
	}))
	if !strings.Contains(entry.Detail(), "0 served to none, 1 refused") {
		t.Fatalf("refused-only Detail = %q", entry.Detail())
	}
}

// Volume and size robustness: many recordings aggregate
// exactly, and a very long segment neither panics nor is
// truncated.
func TestHardeningVolumeAndSize(t *testing.T) {
	exchanges := make([]models.Exchange, 0, 2000)
	for i := 0; i < 2000; i++ {
		identity := "alice"
		if i%2 == 1 {
			identity = "bob"
		}
		exchanges = append(exchanges, ex(identity, "POST", "http://lab/orders/1001/cancel", 200))
	}
	entry := hardeningOnly(t, Analyze(exchanges))
	if entry.Hits != 2000 || entry.Served != 2000 || entry.CrossObjects != 1 ||
		entry.DistinctObjects != 1 || len(entry.ServedBy) != 2 {
		t.Fatalf("volume entry = %+v", entry)
	}
	// A very long hyphenated slug segment is kept whole.
	long := strings.Repeat("segment-", 1250)
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/"+long+"/1001/cancel", 200),
	}))
	if entry.Template != "/"+long+"/{id}/cancel" {
		t.Fatalf("long-segment template length = %d, want %d", len(entry.Template), len(long)+len("/{id}/cancel")+1)
	}
	// A very long unseparated letter run instead folds to
	// {redacted} under the shared token rule, however
	// repetitive it is.
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/"+strings.Repeat("a", 10000)+"/1001/cancel", 200),
	}))
	if entry.Template != "/{redacted}/{id}/cancel" {
		t.Fatalf("long letter-run template = %q, want /{redacted}/{id}/cancel", entry.Template)
	}
}

// Invariant sweep over a deterministic grid of nasty inputs:
// whatever the combination, entries stay internally
// consistent and repeat calls agree.
func TestHardeningInvariantSweep(t *testing.T) {
	methods := []string{"POST", "put", "GET", "", "DELETE", " PATCH"}
	urls := []string{
		"http://lab/orders/1001/cancel",
		"http://lab/orders/1001/CANCEL",
		"http://lab/orders/abc123/force-verify",
		"http://lab/orders/my-secret-order/refund",
		"http://lab/tenants/111/orders/1001/approve",
		"http://lab/orders/cancel",
		"http://lab/orders/1001/cancel.json",
		"http://lab/orders/%31%30%30%31/cancel",
		"http://lab/foo%0abar/orders/1001/cancel",
		"://bad url",
		"",
		"http://lab/orders/550e8400-e29b-41d4-a716-446655440000/publish",
	}
	statuses := []int{0, 199, 200, 204, 299, 302, 400, 401, 403, 404, 429, 500}
	identities := []string{"alice", "bob", "", "Alice"}
	var exchanges []models.Exchange
	for i, method := range methods {
		for j, rawURL := range urls {
			exchanges = append(exchanges, ex(
				identities[(i+j)%len(identities)], method, rawURL,
				statuses[(i*len(urls)+j)%len(statuses)],
			))
		}
	}
	entries := Analyze(exchanges)
	if again := Analyze(exchanges); !reflect.DeepEqual(again, entries) {
		t.Fatalf("repeat Analyze disagrees:\nfirst %+v\nagain %+v", entries, again)
	}
	verdicts := map[string]bool{
		VerdictCrossServed: true, VerdictServed: true, VerdictRefusedOnly: true, VerdictInconclusive: true,
	}
	totalHits := 0
	for _, e := range entries {
		totalHits += e.Hits
		if !verdicts[e.Verdict] {
			t.Errorf("unknown verdict %q in %+v", e.Verdict, e)
		}
		if !strings.HasPrefix(e.Template, "/") {
			t.Errorf("template %q does not start with /", e.Template)
		}
		if e.Hits < 1 || e.Served < 0 || e.Refused < 0 || e.Served+e.Refused > e.Hits {
			t.Errorf("inconsistent counts in %+v", e)
		}
		if e.CrossObjects < 0 || e.CrossObjects > e.DistinctObjects {
			t.Errorf("crossed exceeds distinct in %+v", e)
		}
		if (e.CrossObjects > 0) != (e.Verdict == VerdictCrossServed) {
			t.Errorf("cross/verdict mismatch in %+v", e)
		}
		if e.Verdict == VerdictServed && e.Served == 0 {
			t.Errorf("served verdict with no served hits in %+v", e)
		}
		if len(e.Transitions) == 0 || !slices.IsSorted(e.Transitions) {
			t.Errorf("transitions not sorted/non-empty in %+v", e)
		}
		if !slices.IsSorted(e.ServedBy) {
			t.Errorf("ServedBy not sorted in %+v", e)
		}
		for i := 1; i < len(e.ServedBy); i++ {
			if e.ServedBy[i] == e.ServedBy[i-1] {
				t.Errorf("duplicate ServedBy in %+v", e)
			}
		}
		if (e.Served > 0) != (len(e.ServedBy) > 0) {
			t.Errorf("served/ServedBy mismatch in %+v", e)
		}
		_ = e.Detail() // must not panic on any produced entry
	}
	if totalHits == 0 || totalHits > len(exchanges) {
		t.Errorf("total hits = %d over %d exchanges", totalHits, len(exchanges))
	}
}
