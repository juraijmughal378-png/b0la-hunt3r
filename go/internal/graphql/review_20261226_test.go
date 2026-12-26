package graphql

// Adversarial review 2026-12-26: binding holes in the
// inventory — variables the operation never uses,
// directive-skipped roots, sensitive fields attributed
// across roots, block-string / input-object-default ID
// spellings, and ID canonicalisation gaps. Each test
// was written failing first; positive controls pin that
// a real cross-serve still signals.

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func r26Body(t *testing.T, query string, vars map[string]any) string {
	t.Helper()
	env := map[string]any{"query": query}
	if vars != nil {
		env["variables"] = vars
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func r26Ex(who, req, resp string) models.Exchange {
	return ex(who, "POST", gqlURL, 200, req, resp)
}

// A variable the operation never references cannot bind
// the served object: both identities served their own
// literal ID while an unused $id carried the same value
// — that fabricated a cross-identity serve.
func TestReview20261226UnusedVariableNoCross(t *testing.T) {
	alice := r26Ex("alice",
		r26Body(t, `query($id: ID!) { invoice(id: "1") { id } }`,
			map[string]any{"id": "2"}),
		`{"data":{"invoice":{"id":"1"}}}`)
	bob := r26Ex("bob",
		r26Body(t, `query($id: ID!) { invoice(id: "3") { id } }`,
			map[string]any{"id": "2"}),
		`{"data":{"invoice":{"id":"3"}}}`)
	e := hardeningEntry(t, Analyze([]models.Exchange{alice, bob}), "invoice")
	if e.CrossIDValues != 0 || e.Verdict == VerdictCrossIDServed {
		t.Errorf("unused variable fabricated cross: %+v", e)
	}
	// Same for an unused global-ID variable under any name.
	gid := base64.StdEncoding.EncodeToString([]byte("Document:2"))
	alice = r26Ex("alice",
		r26Body(t, `query($ref: ID!) { invoice(id: "1") { id } }`,
			map[string]any{"ref": gid}),
		`{"data":{"invoice":{"id":"1"}}}`)
	bob = r26Ex("bob",
		r26Body(t, `query($ref: ID!) { invoice(id: "3") { id } }`,
			map[string]any{"ref": gid}),
		`{"data":{"invoice":{"id":"3"}}}`)
	e = hardeningEntry(t, Analyze([]models.Exchange{alice, bob}), "invoice")
	if e.CrossGlobalIDValues != 0 || e.GlobalIDValues != 0 {
		t.Errorf("unused global variable inventoried: %+v", e)
	}
	// Positive control: a used variable still crosses.
	alice = r26Ex("alice",
		r26Body(t, `query($id: ID!) { invoice(id: $id) { id } }`,
			map[string]any{"id": "2"}),
		`{"data":{"invoice":{"id":"2"}}}`)
	bob = r26Ex("bob",
		r26Body(t, `query($id: ID!) { invoice(id: $id) { id } }`,
			map[string]any{"id": "2"}),
		`{"data":{"invoice":{"id":"2"}}}`)
	e = hardeningEntry(t, Analyze([]models.Exchange{alice, bob}), "invoice")
	if e.CrossIDValues != 1 || e.Verdict != VerdictCrossIDServed {
		t.Errorf("used variable cross lost: %+v", e)
	}
}

// A directive-skipped root never executes: it must not
// be inventoried as served (the lone __typename data key
// fed the alias fallback and fabricated a cross-serve).
func TestReview20261226DirectiveSkippedRoot(t *testing.T) {
	cases := []struct {
		name  string
		query string
		vars  map[string]any
		resp  string
	}{
		{"literal skip", `query { invoice(id: "2") @skip(if: true) { id } }`,
			nil, `{"data":{"__typename":"Query"}}`},
		{"variable include false",
			`query($show: Boolean!) { invoice(id: "2") @include(if: $show) { id } }`,
			map[string]any{"show": false}, `{"data":{}}`},
		{"inline fragment skip",
			`query { ... @skip(if: true) { invoice(id: "2") { id } } }`,
			nil, `{"data":{"__typename":"Query"}}`},
		{"root spread skip",
			`query { ...Q @skip(if: true) } fragment Q on Query { invoice(id: "2") { id } }`,
			nil, `{"data":{"__typename":"Query"}}`},
		{"default include false",
			`query($show: Boolean = false) { invoice(id: "2") @include(if: $show) { id } }`,
			nil, `{"data":{}}`},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			r26Ex("alice", r26Body(t, tc.query, tc.vars), tc.resp),
			r26Ex("bob", r26Body(t, tc.query, tc.vars), tc.resp),
		})
		for _, e := range entries {
			if e.RootField == "invoice" &&
				(e.Served != 0 || e.CrossIDValues != 0) {
				t.Errorf("%s: skipped root judged served: %+v", tc.name, e)
			}
		}
	}
	// Positive control: @skip(if: false) executes and crosses.
	q := `query { invoice(id: "2") @skip(if: false) { id } }`
	e := hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, nil), `{"data":{"invoice":{"id":"2"}}}`),
		r26Ex("bob", r26Body(t, q, nil), `{"data":{"invoice":{"id":"2"}}}`),
	}), "invoice")
	if e.CrossIDValues != 1 {
		t.Errorf("skip(if:false) cross lost: %+v", e)
	}
}

// Sensitive presence binds to the root it was served
// under, and an empty value is not an exposure.
func TestReview20261226SensitiveRootBinding(t *testing.T) {
	q := `query { invoice(id: "2") { id } me { password } }`
	resp := `{"data":{"invoice":{"id":"2"},"me":{"password":"hunter2"}}}`
	e := hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, nil), resp)}), "invoice")
	if len(e.SensitiveFields) != 0 || e.Verdict == VerdictSensitiveServed {
		t.Errorf("sensitive field attributed across roots: %+v", e)
	}
	// Empty-string password is not a served secret.
	q2 := `query { me { password } }`
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q2, nil),
			`{"data":{"me":{"password":""}}}`)}), "me")
	if len(e.SensitiveFields) != 0 {
		t.Errorf("empty password flagged sensitive: %+v", e)
	}
	// Positive control: real password under its root flags.
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q2, nil),
			`{"data":{"me":{"password":"hunter2"}}}`)}), "me")
	if len(e.SensitiveFields) != 1 || e.Verdict != VerdictSensitiveServed {
		t.Errorf("real password not flagged: %+v", e)
	}
}

// Block-string IDs and input-object variable defaults
// are ID spellings a server executes; missing them
// missed the cross-serve.
func TestReview20261226BlockStringAndObjectDefault(t *testing.T) {
	q := "query { invoice(id: \"\"\"2\"\"\") { id } }"
	e := hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, nil), `{"data":{"invoice":{"id":"2"}}}`),
		r26Ex("bob", r26Body(t, q, nil), `{"data":{"invoice":{"id":"2"}}}`),
	}), "invoice")
	if e.CrossIDValues != 1 {
		t.Errorf("block-string inline ID cross missed: %+v", e)
	}
	q = "query($id: ID = \"\"\"\n 2\n \"\"\") { invoice(id: $id) { id } }"
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, nil), `{"data":{"invoice":{"id":"2"}}}`),
		r26Ex("bob", r26Body(t, q, map[string]any{"id": "2"}),
			`{"data":{"invoice":{"id":"2"}}}`),
	}), "invoice")
	if e.CrossIDValues != 1 {
		t.Errorf("block-string default ID cross missed: %+v", e)
	}
	q = `mutation($input: UpdateInput = {id: "2", ownerId: "alice"}) ` +
		`{ updateDocument(input: $input) { id } }`
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, nil),
			`{"data":{"updateDocument":{"id":"2"}}}`),
		r26Ex("bob", r26Body(t, q, nil),
			`{"data":{"updateDocument":{"id":"2"}}}`),
	}), "updateDocument")
	if e.CrossIDValues == 0 {
		t.Errorf("input-object default ID cross missed: %+v", e)
	}
	// List-of-objects default and block-string list literal.
	q = `mutation($input: [UpdateInput] = [{id: "2"}]) ` +
		`{ updateDocuments(input: $input) { id } }`
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, nil),
			`{"data":{"updateDocuments":{"id":"2"}}}`),
		r26Ex("bob", r26Body(t, q, nil),
			`{"data":{"updateDocuments":{"id":"2"}}}`),
	}), "updateDocuments")
	if e.CrossIDValues == 0 {
		t.Errorf("list-of-objects default ID cross missed: %+v", e)
	}
	q = "query { nodes(ids: [\"\"\"2\"\"\"]) { id } }"
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, nil), `{"data":{"nodes":[{"id":"2"}]}}`),
		r26Ex("bob", r26Body(t, q, nil), `{"data":{"nodes":[{"id":"2"}]}}`),
	}), "nodes")
	if e.CrossIDValues != 1 {
		t.Errorf("block-string list ID cross missed: %+v", e)
	}
}

// Same object, different spelling: ObjectId case, braced
// UUID, whitespace-padded ID, whitespace-padded global ID.
func TestReview20261226IDSpellingCanonical(t *testing.T) {
	pairs := []struct{ name, a, b string }{
		{"objectid case", "507F1F77BCF86CD799439011",
			"507f1f77bcf86cd799439011"},
		{"braced uuid", "{550e8400-e29b-41d4-a716-446655440000}",
			"550E8400-E29B-41D4-A716-446655440000"},
		{"padded numeric", " 42 ", "42"},
	}
	for _, p := range pairs {
		q := `query($id: ID!) { invoice(id: $id) { id } }`
		e := hardeningEntry(t, Analyze([]models.Exchange{
			r26Ex("alice", r26Body(t, q, map[string]any{"id": p.a}),
				`{"data":{"invoice":{"id":"x"}}}`),
			r26Ex("bob", r26Body(t, q, map[string]any{"id": p.b}),
				`{"data":{"invoice":{"id":"x"}}}`),
		}), "invoice")
		if e.CrossIDValues != 1 {
			t.Errorf("%s: cross missed: %+v", p.name, e)
		}
	}
	gid := base64.StdEncoding.EncodeToString([]byte("Document:2"))
	q := `query($id: ID!) { node(id: $id) { id } }`
	e := hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, map[string]any{"id": " " + gid + " "}),
			`{"data":{"node":{"id":"x"}}}`),
		r26Ex("bob", r26Body(t, q, map[string]any{"id": gid}),
			`{"data":{"node":{"id":"x"}}}`),
	}), "node")
	if e.CrossGlobalIDValues != 1 {
		t.Errorf("padded global ID cross missed: %+v", e)
	}
	// Embedded-newline spelling (lax base64 resolvers).
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, map[string]any{"id": gid[:4] + "\n" + gid[4:]}),
			`{"data":{"node":{"id":"x"}}}`),
		r26Ex("bob", r26Body(t, q, map[string]any{"id": gid}),
			`{"data":{"node":{"id":"x"}}}`),
	}), "node")
	if e.CrossGlobalIDValues != 1 {
		t.Errorf("newline global ID cross missed: %+v", e)
	}
}

// Pinned binding: batch elements and aliases bind by
// position/key — a refused second element/alias must
// not cross, the served first must.
func TestReview20261226BatchAliasBindingPinned(t *testing.T) {
	batch := `[{"query":"query { invoice(id: \"1\") { id } }"},` +
		`{"query":"query { invoice(id: \"2\") { id } }"}]`
	resp := `[{"data":{"invoice":{"id":"1"}}},` +
		`{"data":{"invoice":null},"errors":[{"message":"no","path":["invoice"]}]}]`
	e := hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", batch, resp), r26Ex("bob", batch, resp)}), "invoice")
	if e.CrossIDValues != 1 || e.Refused != 2 {
		t.Errorf("batch binding: %+v, want cross=1 refused=2", e)
	}
	q := `query { a: invoice(id: "1") { id } b: invoice(id: "2") { id } }`
	resp = `{"data":{"a":{"id":"1"},"b":null},` +
		`"errors":[{"message":"no","path":["b"]}]}`
	e = hardeningEntry(t, Analyze([]models.Exchange{
		r26Ex("alice", r26Body(t, q, nil), resp),
		r26Ex("bob", r26Body(t, q, nil), resp)}), "invoice")
	if e.CrossIDValues != 1 || e.Refused != 2 {
		t.Errorf("alias binding: %+v, want cross=1 refused=2", e)
	}
}
