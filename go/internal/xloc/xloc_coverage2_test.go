package xloc

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Detail's duplicate-param and
// array-id shapes (the conflicts themselves were
// already tested; only their one-sentence Detail was
// not), observeBody's JSON-error return, and
// scalarID's float/bool rejects. The existing ex()
// helper from xloc_test.go is reused.
func findConflict(t *testing.T, conflicts []Conflict, kind string) Conflict {
	t.Helper()
	for _, c := range conflicts {
		if c.Kind == kind {
			return c
		}
	}
	t.Fatalf("no %s conflict in %+v", kind, conflicts)
	return Conflict{}
}

func TestDetailDuplicateParam(t *testing.T) {
	c := findConflict(t, FindConflicts([]models.Exchange{
		ex("GET", "https://api.example.test/v1/orders?orderId=1043&orderId=1044", ""),
	}), KindDuplicateParam)
	if !strings.Contains(c.Detail(), "repeats in the query") {
		t.Fatalf("duplicate detail = %q", c.Detail())
	}
	c = findConflict(t, FindConflicts([]models.Exchange{
		ex("POST", "https://api.example.test/v1/orders", "orderId=1043&orderId=1044"),
	}), KindDuplicateParam)
	if !strings.Contains(c.Detail(), "repeats in the body") {
		t.Fatalf("duplicate detail = %q", c.Detail())
	}
}

func TestDetailArrayID(t *testing.T) {
	c := findConflict(t, FindConflicts([]models.Exchange{
		ex("POST", "http://127.0.0.1:3000/api/users", `{"user_id": [42, 99]}`),
	}), KindArrayID)
	if !strings.Contains(c.Detail(), "array of 2 distinct IDs") {
		t.Fatalf("array detail = %q", c.Detail())
	}
}

func TestObserveBodyInvalidJSON(t *testing.T) {
	// A "{" body that does not parse yields nothing —
	// and must not panic or flag.
	if got := FindConflicts([]models.Exchange{
		ex("POST", "https://api.example.test/v1/orders", `{"orderId": }`),
	}); len(got) != 0 {
		t.Fatalf("invalid JSON must not conflict: %+v", got)
	}
	// A body that is neither JSON nor form pairs yields
	// nothing either.
	if got := FindConflicts([]models.Exchange{
		ex("POST", "https://api.example.test/v1/orders", "just some text"),
	}); len(got) != 0 {
		t.Fatalf("plain text body must not conflict: %+v", got)
	}
}

func TestScalarIDRejects(t *testing.T) {
	if _, ok := scalarID(1.5); ok {
		// scalarID takes any; a float64 (not a
		// json.Number) hits the default branch.
		t.Fatalf("float64 must be rejected")
	}
	if _, ok := scalarID(true); ok {
		t.Fatalf("bool must be rejected")
	}
	// A float json.Number ("1.5") fails ParseInt.
	// It reaches scalarID through a JSON body: the
	// float orderId is simply not observed.
	if got := FindConflicts([]models.Exchange{
		ex("POST", "https://api.example.test/v1/orders", `{"orderId": 1.5}`),
	}); len(got) != 0 {
		t.Fatalf("float ID must not be observed: %+v", got)
	}
	// An integer json.Number is observed: a bare "id"
	// body field matches the path resource (the path
	// ID is the resource's id).
	if got := FindConflicts([]models.Exchange{
		ex("PUT", "http://127.0.0.1:3000/api/orders/1043", `{"id": 1044}`),
	}); len(got) == 0 {
		t.Fatalf("integer ID cross-location must conflict")
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were Detail's cross-location
// sentence, the unparseable-URL guards in observePath
// and observeQuery, observeQuery's malformed query
// and its UUID-shaped value under a non-ID name,
// observeBody's denied-name form field, and
// FindConflicts' parameter sort tiebreak.
// canonicalKey's empty-after-strip branch
// (xloc.go:181-183) is unreachable by design: any
// name that would strip to "" is exactly "id", which
// returns at the earlier guard.
func TestDetailCrossLocation(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("GET", "https://api.example.test/api/orders/1043?orderId=999", ""),
	})
	if len(found) != 1 || found[0].Kind != KindCrossLocation {
		t.Fatalf("found = %+v", found)
	}
	if got := found[0].Detail(); !strings.Contains(got, "carries different values by location") {
		t.Fatalf("Detail = %q", got)
	}
}

func TestUnparseableURLGuards(t *testing.T) {
	// A URL url.Parse rejects yields no observation
	// and no panic from any of the three observers.
	found := FindConflicts([]models.Exchange{
		ex("GET", "://bad url", `{"userId": "u-1"}`),
	})
	if len(found) != 0 {
		t.Fatalf("found = %+v", found)
	}
}

func TestMalformedQuerySkipped(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("GET", "https://api.example.test/api/orders/1043?orderId=%zz", ""),
	})
	if len(found) != 0 {
		t.Fatalf("malformed query must yield no observation: %+v", found)
	}
}

func TestUUIDShapedValueUnderPlainName(t *testing.T) {
	// "ref" is not an ID name, but its UUID value is
	// ID-shaped, so it is collected and conflicts
	// with the path's ref segment.
	found := FindConflicts([]models.Exchange{
		ex("GET", "https://api.example.test/api/ref/1043?ref=550e8400-e29b-41d4-a716-446655440000", ""),
	})
	if len(found) != 1 || found[0].Parameter != "ref" {
		t.Fatalf("found = %+v", found)
	}
}

func TestFormBodyDenyNames(t *testing.T) {
	// session_id is a denied name: a form body
	// carrying it yields no observation.
	found := FindConflicts([]models.Exchange{
		ex("POST", "https://api.example.test/api/login", `session_id=12345`),
	})
	if len(found) != 0 {
		t.Fatalf("denied form field must yield nothing: %+v", found)
	}
	// The same value under a real ID name is collected.
	found = FindConflicts([]models.Exchange{
		ex("POST", "https://api.example.test/api/orders", `order_id=1043&order_id=1044`),
	})
	if len(found) != 1 || found[0].Kind != KindDuplicateParam {
		t.Fatalf("duplicate form field = %+v", found)
	}
}

func TestSortParameterTiebreak(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		// "order" conflicts path vs query; "item"
		// conflicts query vs body. Both are
		// cross-location in the same exchange.
		ex("GET", "https://api.example.test/api/orders/1043?orderId=999&itemId=55", `{"itemId": 77}`),
	})
	if len(found) != 2 {
		t.Fatalf("found = %+v, want 2", found)
	}
	// Both cross-location (same rank): parameter
	// order decides — "item" before "order".
	if found[0].Parameter != "item" || found[1].Parameter != "order" {
		t.Fatalf("order = %s, %s", found[0].Parameter, found[1].Parameter)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were canonicalKey's empty-after-
// strip return, observeBody's malformed-JSON return
// and its UUID-shaped form value, and FindConflicts'
// kind-rank sort (a duplicate-param and a
// cross-location conflict in one exchange).
func TestCanonicalKeyEdges(t *testing.T) {
	if got := canonicalKey("_"); got != "id" {
		t.Fatalf("underscore-only = %q", got)
	}
	if got := canonicalKey("Id"); got != "id" {
		t.Fatalf("Id = %q", got)
	}
	if got := canonicalKey("orders"); got != "order" {
		t.Fatalf("orders = %q", got)
	}
	if got := canonicalKey("address"); got != "address" {
		t.Fatalf("address must survive: %q", got)
	}
}

func TestObserveBodyEdges(t *testing.T) {
	// Malformed JSON starting with { is skipped.
	var out []observation
	observeBody(`{"a": `, &out)
	if len(out) != 0 {
		t.Fatalf("malformed JSON = %+v", out)
	}
	// A UUID-shaped value under a plain form name is
	// collected (shaped even without an ID name).
	out = nil
	observeBody("ref=550e8400-e29b-41d4-a716-446655440000", &out)
	if len(out) != 1 || out[0].location != "body" {
		t.Fatalf("uuid form value = %+v", out)
	}
	// A plain value under a plain name is not.
	out = nil
	observeBody("ref=hello", &out)
	if len(out) != 0 {
		t.Fatalf("plain form value = %+v", out)
	}
}

func TestSortKindRankTiebreak(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		// Path id 42 vs query user_id: cross-location.
		// Query user_id twice: duplicate-param. Both
		// in one exchange.
		ex("GET", "https://api.example.test/api/users/42?user_id=42&user_id=43", ""),
	})
	if len(found) != 2 {
		t.Fatalf("found = %+v, want 2", found)
	}
	// kindRank decides across kinds: cross-location
	// ranks before duplicate-param.
	if found[0].Kind != KindCrossLocation || found[1].Kind != KindDuplicateParam {
		t.Fatalf("kind order = %s, %s", found[0].Kind, found[1].Kind)
	}
}
