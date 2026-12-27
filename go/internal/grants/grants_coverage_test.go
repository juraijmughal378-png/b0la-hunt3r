package grants

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the branches the main suite does
// not reach: every Detail verdict, idString shapes,
// responseDelivers shapes, and nested body-ID
// collection.

func TestDetailEveryVerdict(t *testing.T) {
	cases := []struct {
		grant Grant
		want  []string
	}{
		{Grant{Kind: "share", IdentityLabel: "alice", ObjectID: "550e8400-e29b-41d4-a716-446655440000", Verdict: VerdictOutlivesRevocation, RevokedIndex: 3},
			[]string{"outlived", "exchange 3", "CVE-2026-66000"}},
		{Grant{Kind: "share", IdentityLabel: "alice", ObjectID: "550e8400-e29b-41d4-a716-446655440000", Verdict: VerdictRevokedCleanly, RevokedIndex: 3},
			[]string{"revoked", "no later exchange delivered"}},
		{Grant{Kind: "webhook", IdentityLabel: "bob", ObjectID: "abc123", Verdict: VerdictRevalidated},
			[]string{"never revoked", "re-checked"}},
		{Grant{Kind: "share", IdentityLabel: "alice", ObjectID: "abc123", Verdict: VerdictUnvalidated},
			[]string{"never revoked or re-checked"}},
		{Grant{Kind: "share", IdentityLabel: "alice", ObjectID: "", Verdict: VerdictInconclusive},
			[]string{"names no object ID", "lifetime cannot be tracked"}},
		{Grant{Kind: "share", IdentityLabel: "alice", ObjectID: "abc123", Verdict: VerdictInconclusive},
			[]string{"refused at creation"}},
		{Grant{Kind: "share", IdentityLabel: "alice", ObjectID: "", Verdict: VerdictOutlivesRevocation, RevokedIndex: 1},
			[]string{"(unscoped — no object ID in the request)"}},
	}
	for _, tc := range cases {
		d := tc.grant.Detail()
		for _, want := range tc.want {
			if !strings.Contains(d, want) {
				t.Errorf("Detail(%+v) = %q, missing %q", tc.grant, d, want)
			}
		}
	}
}

func TestIDStringShapes(t *testing.T) {
	if v, ok := idString("abc"); !ok || v != "abc" {
		t.Fatalf("string: %q %v", v, ok)
	}
	if v, ok := idString(json.Number("42")); !ok || v != "42" {
		t.Fatalf("integer number: %q %v", v, ok)
	}
	if _, ok := idString(json.Number("1.5")); ok {
		t.Fatalf("float number accepted as ID")
	}
	if _, ok := idString(true); ok {
		t.Fatalf("bool accepted as ID")
	}
	if _, ok := idString(nil); ok {
		t.Fatalf("nil accepted as ID")
	}
}

func TestResponseDeliversShapes(t *testing.T) {
	// Object ID as a path segment.
	if !responseDelivers(ex("alice", "GET", "http://lab/api/documents/550e8400-e29b-41d4-a716-446655440000", 200, "", `{"title":"x"}`), "550e8400-e29b-41d4-a716-446655440000") {
		t.Fatalf("path segment delivery missed")
	}
	// Long ID as a bare substring of the body.
	if !responseDelivers(ex("alice", "GET", "http://lab/api/documents", 200, "", `{"doc": "550e8400-e29b-41d4-a716-446655440000"}`), "550e8400-e29b-41d4-a716-446655440000") {
		t.Fatalf("long-ID substring delivery missed")
	}
	// Short numeric ID needs an id/*_id JSON field, not a
	// bare substring: {"count": 3} is not delivery of "3".
	if responseDelivers(ex("alice", "GET", "http://lab/api/documents", 200, "", `{"count": 3}`), "3") {
		t.Fatalf("bare substring counted as delivery for short ID")
	}
	if !responseDelivers(ex("alice", "GET", "http://lab/api/documents", 200, "", `{"document_id": 3}`), "3") {
		t.Fatalf("id-field delivery missed for short ID")
	}
	if !responseDelivers(ex("alice", "GET", "http://lab/api/documents", 200, "", `{"id": "3"}`), "3") {
		t.Fatalf("quoted id-field delivery missed")
	}
	// Empty body delivers nothing.
	if responseDelivers(ex("alice", "GET", "http://lab/api/documents", 200, "", `{"title":"x"}`), "550e8400-e29b-41d4-a716-446655440000") {
		t.Fatalf("empty body counted as delivery")
	}
}

func TestCollectBodyIDsNestedAndBareUUID(t *testing.T) {
	// No ID in the path: the grant's object comes from
	// the body. Nested arrays and objects are walked, a
	// bare UUID is collected by shape alone, and a
	// repeated ID is recorded once.
	grants := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/share", 200,
			`{"items": [{"document_id": "550e8400-e29b-41d4-a716-446655440000"}, {"user_id": "u1"}], "ref": "550e8400-e29b-41d4-a716-446655440001", "dup": "550e8400-e29b-41d4-a716-446655440000"}`, ""),
	})
	if len(grants) != 1 {
		t.Fatalf("grants=%+v", grants)
	}
	if grants[0].ObjectID != "550e8400-e29b-41d4-a716-446655440000" {
		t.Fatalf("object=%q want first body ID", grants[0].ObjectID)
	}
	// A body with no ID-shaped values names no object:
	// the grant is unscoped, not dropped.
	grants = Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/share", 200, `{"note": "hello"}`, ""),
	})
	if len(grants) != 1 || grants[0].ObjectID != "" {
		t.Fatalf("unscoped grant: %+v", grants)
	}
	if d := grants[0].Detail(); !strings.Contains(d, "names no object ID") {
		t.Fatalf("unscoped detail: %s", d)
	}
}
