package graphql

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. Several encode the
// documented contract and FAIL on real bugs (reported
// to the parent, not fixed here):
//   - sensitive verdict without the field in served data
//   - sensitive field selected only via a fragment
//     definition is missed
//   - batch whose first element has no query/extensions
//     drops the whole batch
//   - id-like name regex matches valid/grid/paid
//   - ids list variables are not harvested
//   - same ID value under different variable names
//     does not cross; UUID case differs
//   - large numeric IDs lose precision via float64
//   - inline ID harvested from a string literal
//   - '#' inside a string literal eats the selection
//   - fragment-first / multi-operation documents
//   - absent root field served via other root's data
//   - empty errors[] counts as refusal
//   - IDs attributed to every root field in an operation
//   - duplicate nested ID names: nondeterministic value

func hardeningEntry(t *testing.T, entries []Entry, root string) Entry {
	t.Helper()
	for _, e := range entries {
		if e.RootField == root {
			return e
		}
	}
	t.Fatalf("no entry for root %q in %+v", root, entries)
	return Entry{}
}

func TestHardeningEmptyMalformedAndDeterministic(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil = %+v", got)
	}
	bad := []models.Exchange{
		ex("alice", "POST", gqlURL, 200, ``, `{}`),
		ex("alice", "POST", gqlURL, 200, `not json`, `{}`),
		ex("alice", "POST", gqlURL, 200, `{"query":""}`, `{}`),
		ex("alice", "POST", gqlURL, 200, `{"query":123}`, `{}`),
		ex("alice", "POST", gqlURL, 200, `{"variables":{"id":"1"}}`, `{}`),
		ex("alice", "POST", gqlURL, 200, `[]`, `[]`),
		ex("alice", "POST", gqlURL, 200, `{"query":"{ user { id } }","variables":"oops"}`, `{"data":{"user":{"id":"1"}}}`),
	}
	// Last one: variables as a string is invalid GraphQL
	// envelope; whether inventoried or not, no panic and
	// no ID variable may be invented.
	entries := Analyze(bad)
	for _, e := range entries {
		if len(e.IDVariables) != 0 {
			t.Fatalf("invented ID variables: %+v", e)
		}
	}

	input := []models.Exchange{
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ user(id: "42") { id } }`, ""), `{"data":{"user":{"id":"42"}}}`),
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: "42") { id } }`, ""), `{"data":{"user":{"id":"42"}}}`),
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ me { id } }`, ""), `{"data":{"me":{"id":"1"}}}`),
	}
	snapshot := append([]models.Exchange{}, input...)
	base := Analyze(input)
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatal("input mutated")
	}
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, base) {
		t.Fatalf("reversed differs:\n%+v\n%+v", got, base)
	}
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, base) {
			t.Fatalf("run %d differs", i)
		}
	}
	// Mutating a returned entry must not poison re-runs.
	if len(base) > 0 && len(base[0].Identities) > 0 {
		base[0].Identities[0] = "MUTATED"
		if got := Analyze(input); got[0].Identities[0] == "MUTATED" {
			t.Fatal("returned slices alias shared state")
		}
	}
}

func TestHardeningStatusBoundaries(t *testing.T) {
	cases := []struct {
		status  int
		verdict string
	}{
		{0, VerdictInconclusive}, {199, VerdictInconclusive},
		{200, VerdictServed}, {201, VerdictServed}, {299, VerdictServed},
		{300, VerdictInconclusive}, {400, VerdictInconclusive},
		{401, VerdictRefusedOnly}, {403, VerdictRefusedOnly}, {404, VerdictRefusedOnly},
		{405, VerdictInconclusive}, {429, VerdictInconclusive}, {500, VerdictInconclusive},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, tc.status, gqlReq(`{ me { id } }`, ""), `{"data":{"me":{"id":"1"}}}`),
		})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict {
			t.Errorf("status %d = %+v, want %s", tc.status, entries, tc.verdict)
		}
	}
	// Refusal statuses win even when data is present;
	// served+refused mix is plain served, never refused-only.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ me { id } }`, ""), `{"data":{"me":{"id":"1"}}}`),
		ex("bob", "POST", gqlURL, 403, gqlReq(`{ me { id } }`, ""), `{"data":{"me":{"id":"2"}}}`),
	})
	e := hardeningEntry(t, entries, "me")
	if e.Served != 1 || e.Refused != 1 || e.Verdict != VerdictServed {
		t.Fatalf("mixed = %+v", e)
	}
}

func TestHardeningPartialDataAndEmptyErrors(t *testing.T) {
	// Partial data: root present plus errors for a
	// subfield is still a serve of the root.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: "1") { id email } }`, ""),
			`{"data":{"user":{"id":"1","email":null}},"errors":[{"message":"email denied","path":["user","email"]}]}`),
	})
	if e := hardeningEntry(t, entries, "user"); e.Verdict != VerdictServed || e.Served != 1 {
		t.Fatalf("partial data = %+v", e)
	}
	// Empty errors array is not a refusal.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: "1") { id } }`, ""),
			`{"data":{"user":null},"errors":[]}`),
	})
	if e := hardeningEntry(t, entries, "user"); e.Refused != 0 || e.Verdict != VerdictInconclusive {
		t.Fatalf("empty errors = %+v, want inconclusive, 0 refused", e)
	}
	// Scalar/empty-container root values are serves.
	for _, resp := range []string{
		`{"data":{"count":0}}`, `{"data":{"ok":false}}`,
		`{"data":{"items":[]}}`, `{"data":{"name":""}}`,
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(`{ count }`, ""), resp),
		})
		if len(entries) != 1 || entries[0].Served != 1 {
			t.Errorf("resp %s = %+v, want served", resp, entries)
		}
	}
}

func TestHardeningAbsentRootNotServedByOtherRoot(t *testing.T) {
	// No alias in the document: data for "me" must not
	// make the absent "user" root count as served.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: "1") { id } me { id } }`, ""),
			`{"data":{"me":{"id":"9"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ user(id: "1") { id } me { id } }`, ""),
			`{"data":{"me":{"id":"8"}}}`),
	})
	user := hardeningEntry(t, entries, "user")
	if user.Served != 0 || user.Verdict == VerdictCrossIDServed {
		t.Fatalf("absent root counted served/cross: %+v", user)
	}
	if me := hardeningEntry(t, entries, "me"); me.Served != 2 {
		t.Fatalf("me = %+v", me)
	}
}

func TestHardeningSensitiveRequiresPresenceInData(t *testing.T) {
	// Doc: "selected and present in the served data".
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ me { id passwordHash } }`, ""),
			`{"data":{"me":{"id":"1"}}}`),
	})
	e := hardeningEntry(t, entries, "me")
	if e.Verdict == VerdictSensitiveServed || len(e.SensitiveFields) != 0 {
		t.Fatalf("absent sensitive field flagged: %+v", e)
	}
	// Refused sensitive selection is not served either.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 403, gqlReq(`{ me { passwordHash } }`, ""), `{"errors":[{"message":"no"}]}`),
	})
	e = hardeningEntry(t, entries, "me")
	if e.Verdict != VerdictRefusedOnly || len(e.SensitiveFields) != 0 {
		t.Fatalf("refused sensitive = %+v", e)
	}
	// Lookalike names stay quiet; normalised variants flag.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ me { id tokenCount author secretary } }`, ""),
			`{"data":{"me":{"id":"1","tokenCount":3,"author":"a","secretary":"s"}}}`),
	})
	if e := hardeningEntry(t, entries, "me"); len(e.SensitiveFields) != 0 {
		t.Fatalf("lookalikes flagged: %+v", e)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ me { access_token resetToken } }`, ""),
			`{"data":{"me":{"access_token":"x","resetToken":"y"}}}`),
	})
	if e := hardeningEntry(t, entries, "me"); e.Verdict != VerdictSensitiveServed || len(e.SensitiveFields) != 2 {
		t.Fatalf("variants = %+v", e)
	}
}

func TestHardeningSensitiveViaFragment(t *testing.T) {
	q := `query { me { ...Bits } } fragment Bits on User { id passwordHash }`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, ""), `{"data":{"me":{"id":"1","passwordHash":"x"}}}`),
	})
	e := hardeningEntry(t, entries, "me")
	if e.Verdict != VerdictSensitiveServed {
		t.Fatalf("fragment sensitive missed: %+v", e)
	}
}

func TestHardeningBatchEdges(t *testing.T) {
	// First element without query/extensions must not
	// drop a valid second operation.
	req := `[{"variables":{}},` + gqlReq(`{ me { id } }`, "") + `]`
	resp := `[{},{"data":{"me":{"id":"1"}}}]`
	entries := Analyze([]models.Exchange{ex("alice", "POST", gqlURL, 200, req, resp)})
	if len(entries) != 1 || entries[0].RootField != "me" || entries[0].Served != 1 {
		t.Fatalf("batch with empty first = %+v", entries)
	}
	// Batch response shorter than request: unmatched
	// operations are inconclusive, never served by a
	// sibling's data.
	req = `[` + gqlReq(`{ me { id } }`, "") + `,` + gqlReq(`{ user(id: "1") { id } }`, "") + `]`
	resp = `[{"data":{"me":{"id":"1"}}}]`
	entries = Analyze([]models.Exchange{ex("alice", "POST", gqlURL, 200, req, resp)})
	if e := hardeningEntry(t, entries, "user"); e.Served != 0 {
		t.Fatalf("unmatched batch op served: %+v", e)
	}
	// Per-element refusal inside a batch.
	req = `[` + gqlReq(`{ me { id } }`, "") + `,` + gqlReq(`{ admin { id } }`, "") + `]`
	resp = `[{"data":{"me":{"id":"1"}}},{"data":{"admin":null},"errors":[{"message":"no"}]}]`
	entries = Analyze([]models.Exchange{ex("alice", "POST", gqlURL, 200, req, resp)})
	if e := hardeningEntry(t, entries, "admin"); e.Refused != 1 || e.Served != 0 {
		t.Fatalf("batch refusal = %+v", e)
	}
}

func TestHardeningIDNameBoundaries(t *testing.T) {
	// valid/grid/paid/android end in "id" but are not
	// identifier variables.
	for _, name := range []string{"valid", "grid", "paid", "android", "hybrid"} {
		vars := fmt.Sprintf(`{"%s":"42"}`, name)
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(`{ me { id } }`, vars), `{"data":{"me":{"id":"1"}}}`),
			ex("bob", "POST", gqlURL, 200, gqlReq(`{ me { id } }`, vars), `{"data":{"me":{"id":"2"}}}`),
		})
		e := hardeningEntry(t, entries, "me")
		if len(e.IDVariables) != 0 || e.Verdict == VerdictCrossIDServed {
			t.Errorf("%s harvested as ID: %+v", name, e)
		}
	}
	// Real shapes still harvest.
	for _, name := range []string{"id", "userId", "user_id", "userID", "uuid", "orderUuid"} {
		vars := fmt.Sprintf(`{"%s":"42"}`, name)
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(`{ me { id } }`, vars), `{"data":{"me":{"id":"1"}}}`),
		})
		if e := hardeningEntry(t, entries, "me"); len(e.IDVariables) != 1 {
			t.Errorf("%s not harvested: %+v", name, e)
		}
	}
	// Bool/null/empty ID variables are not values.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ me { id } }`, `{"id":true,"userId":null,"orderId":""}`),
			`{"data":{"me":{"id":"1"}}}`),
	})
	if e := hardeningEntry(t, entries, "me"); len(e.IDVariables) != 0 {
		t.Fatalf("bool/null/empty harvested: %+v", e)
	}
}

func TestHardeningIDListVariablesCross(t *testing.T) {
	for _, vars := range []string{`{"ids":["42","43"]}`, `{"userIds":["42"]}`, `{"input":{"ids":[42]}}`} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(`query($ids: [ID!]) { users(ids: $ids) { id } }`, vars), `{"data":{"users":[{"id":"42"}]}}`),
			ex("bob", "POST", gqlURL, 200, gqlReq(`query($ids: [ID!]) { users(ids: $ids) { id } }`, vars), `{"data":{"users":[{"id":"42"}]}}`),
		})
		e := hardeningEntry(t, entries, "users")
		if e.Verdict != VerdictCrossIDServed {
			t.Errorf("vars %s: list IDs not crossed: %+v", vars, e)
		}
	}
}

func TestHardeningCrossIDValueIdentity(t *testing.T) {
	// Same value under different variable names.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`query($userId: ID!) { user(id: $userId) { id } }`, `{"userId":"42"}`), `{"data":{"user":{"id":"42"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":"42"}`), `{"data":{"user":{"id":"42"}}}`),
	})
	if e := hardeningEntry(t, entries, "user"); e.Verdict != VerdictCrossIDServed {
		t.Errorf("same value, different var name: %+v", e)
	}
	// UUID case is the same object.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE") { id } }`, ""), `{"data":{"user":{"id":"x"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ user(id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee") { id } }`, ""), `{"data":{"user":{"id":"x"}}}`),
	})
	if e := hardeningEntry(t, entries, "user"); e.Verdict != VerdictCrossIDServed {
		t.Errorf("UUID case split: %+v", e)
	}
	// Numeric variable vs string variable, same value.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":42}`), `{"data":{"user":{"id":"42"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":"42"}`), `{"data":{"user":{"id":"42"}}}`),
	})
	if e := hardeningEntry(t, entries, "user"); e.Verdict != VerdictCrossIDServed {
		t.Errorf("numeric/string split: %+v", e)
	}
	// Same identity twice is not a cross; refused second
	// identity is not a cross.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: "42") { id } }`, ""), `{"data":{"user":{"id":"42"}}}`),
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: "42") { id } }`, ""), `{"data":{"user":{"id":"42"}}}`),
		ex("bob", "POST", gqlURL, 403, gqlReq(`{ user(id: "42") { id } }`, ""), `{"errors":[{"message":"no"}]}`),
	})
	if e := hardeningEntry(t, entries, "user"); e.CrossIDValues != 0 || e.Verdict == VerdictCrossIDServed {
		t.Fatalf("false cross: %+v", e)
	}
}

func TestHardeningLargeNumericIDPrecision(t *testing.T) {
	// Distinct int64 IDs must not collide via float64.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":9007199254740993}`), `{"data":{"user":{"id":"a"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":9007199254740992}`), `{"data":{"user":{"id":"b"}}}`),
	})
	if e := hardeningEntry(t, entries, "user"); e.CrossIDValues != 0 {
		t.Fatalf("float64 collision manufactured cross: %+v", e)
	}
}

func TestHardeningInlineIDNotFromStringOrComment(t *testing.T) {
	q := `{ search(q: "id: 42") { id } }`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, ""), `{"data":{"search":{"id":"1"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, ""), `{"data":{"search":{"id":"2"}}}`),
	})
	e := hardeningEntry(t, entries, "search")
	if len(e.IDVariables) != 0 || e.Verdict == VerdictCrossIDServed {
		t.Fatalf("ID harvested from string literal: %+v", e)
	}
	q = "# user(id: 42)\n{ me { id } }"
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, ""), `{"data":{"me":{"id":"1"}}}`),
	})
	if e := hardeningEntry(t, entries, "me"); len(e.IDVariables) != 0 {
		t.Errorf("ID harvested from comment: %+v", e)
	}
	// Negative and float inline IDs are real arguments.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: -42) { id } }`, ""), `{"data":{"user":{"id":"x"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ user(id: -42) { id } }`, ""), `{"data":{"user":{"id":"x"}}}`),
	})
	if e := hardeningEntry(t, entries, "user"); e.Verdict != VerdictCrossIDServed {
		t.Errorf("negative inline ID missed: %+v", e)
	}
}

func TestHardeningHashInsideStringLiteral(t *testing.T) {
	q := `{ search(q: "#tag") { id passwordHash } }`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, ""), `{"data":{"search":{"id":"1","passwordHash":"x"}}}`),
	})
	e := hardeningEntry(t, entries, "search")
	if e.Verdict != VerdictSensitiveServed {
		t.Fatalf("'#' in string ate selection: %+v", e)
	}
	// Braces/parens inside strings do not end the set.
	q = `{ search(q: "} ) {") { id } me { id } }`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, ""), `{"data":{"search":{"id":"1"},"me":{"id":"2"}}}`),
	})
	if len(entries) != 2 {
		t.Fatalf("string braces broke roots: %+v", entries)
	}
}

func TestHardeningFragmentFirstAndMultiOperation(t *testing.T) {
	q := `fragment Bits on User { id email } query { user(id: "1") { ...Bits } }`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, ""), `{"data":{"user":{"id":"1"}}}`),
	})
	if len(entries) != 1 || entries[0].RootField != "user" {
		t.Errorf("fragment-first document dropped: %+v", entries)
	}
	// Two operations: with operationName selecting the
	// second, that operation is the one inventoried.
	body := `{"query":"query A { me { id } } query B { user(id: \"1\") { id } }","operationName":"B"}`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, body, `{"data":{"user":{"id":"1"}}}`),
	})
	if len(entries) != 1 || entries[0].RootField != "user" {
		t.Errorf("operationName ignored: %+v", entries)
	}
}

func TestHardeningIDsAttributedPerRoot(t *testing.T) {
	// user ID differs per identity, post ID is shared:
	// only post may cross.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: "1") { id } post(id: "2") { id } }`, ""),
			`{"data":{"user":{"id":"1"},"post":{"id":"2"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ user(id: "9") { id } post(id: "2") { id } }`, ""),
			`{"data":{"user":{"id":"9"},"post":{"id":"2"}}}`),
	})
	if e := hardeningEntry(t, entries, "user"); e.CrossIDValues != 0 {
		t.Errorf("post ID attributed to user: %+v", e)
	}
	if e := hardeningEntry(t, entries, "post"); e.Verdict != VerdictCrossIDServed {
		t.Errorf("post cross missed: %+v", e)
	}
}

func TestHardeningDuplicateNestedIDDeterministic(t *testing.T) {
	vars := `{"a":{"id":"1"},"b":{"id":"2"}}`
	verdicts := map[string]int{}
	for i := 0; i < 100; i++ {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(`query($a: In, $b: In) { user(input: $a) { id } }`, vars), `{"data":{"user":{"id":"x"}}}`),
			ex("bob", "POST", gqlURL, 200, gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":"1"}`), `{"data":{"user":{"id":"x"}}}`),
		})
		verdicts[hardeningEntry(t, entries, "user").Verdict]++
	}
	if len(verdicts) != 1 {
		t.Fatalf("nondeterministic verdicts over identical input: %v", verdicts)
	}
}

func TestHardeningIntrospectionAndMutationEdges(t *testing.T) {
	// Refused introspection is not introspection_served.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ __schema { types { name } } }`, ""),
			`{"data":{"__schema":null},"errors":[{"message":"disabled"}]}`),
	})
	e := hardeningEntry(t, entries, "__schema")
	if e.Verdict == VerdictIntrospectionServed || !e.Introspection {
		t.Fatalf("refused introspection = %+v", e)
	}
	// Aliased introspection still introspection.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ s: __schema { types { name } } }`, ""),
			`{"data":{"s":{"types":[]}}}`),
	})
	if e := hardeningEntry(t, entries, "__schema"); e.Verdict != VerdictIntrospectionServed {
		t.Fatalf("aliased introspection = %+v", e)
	}
	// Mutation served to one, refused for another: not
	// multi-identity.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`mutation { updateProfile { id } }`, ""), `{"data":{"updateProfile":{"id":"1"}}}`),
		ex("bob", "POST", gqlURL, 403, gqlReq(`mutation { updateProfile { id } }`, ""), `{"errors":[{"message":"no"}]}`),
	})
	if e := hardeningEntry(t, entries, "updateProfile"); e.Verdict == VerdictMutationMulti {
		t.Fatalf("refused mutation counted multi: %+v", e)
	}
	// Persisted query served to two identities stays
	// inconclusive, never cross/served.
	req := `{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, req, `{"data":{"me":{"id":"1"}}}`),
		ex("bob", "POST", gqlURL, 200, req, `{"data":{"me":{"id":"1"}}}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInconclusive || entries[0].Served != 0 {
		t.Fatalf("persisted = %+v", entries)
	}
}

func TestHardeningGetAndEndpointEdges(t *testing.T) {
	// GET with malformed variables: query still read,
	// no invented IDs.
	u := gqlURL + `?query=%7Bme%7Bid%7D%7D&variables=notjson`
	entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200, "", `{"data":{"me":{"id":"1"}}}`)})
	if len(entries) != 1 || len(entries[0].IDVariables) != 0 {
		t.Fatalf("GET malformed variables = %+v", entries)
	}
	// GET persisted-query extensions parameter.
	u = gqlURL + `?extensions=%7B%22persistedQuery%22%3A%7B%22version%22%3A1%2C%22sha256Hash%22%3A%22abc%22%7D%7D`
	entries = Analyze([]models.Exchange{ex("alice", "GET", u, 200, "", `{"data":{"me":{"id":"1"}}}`)})
	if len(entries) != 1 || entries[0].Operation != "persisted" {
		t.Fatalf("GET persisted dropped: %+v", entries)
	}
	// Endpoint query/fragment/secrets never recorded.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL+`?token=canary-secret#frag`, 200, gqlReq(`{ me { id } }`, ""), `{"data":{"me":{"id":"1"}}}`),
	})
	if len(entries) != 1 || strings.Contains(entries[0].Endpoint+entries[0].Detail(), "canary-secret") {
		t.Fatalf("endpoint leak: %+v", entries)
	}
}

func TestHardeningNoValuesInReportAndScale(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < 500; i++ {
		label := "alice"
		if i%2 == 1 {
			label = "bob"
		}
		exchanges = append(exchanges, ex(label, "POST", gqlURL, 200,
			gqlReq(`query($id: ID!) { user(id: $id) { id passwordHash } }`, `{"id":"canary-id-42"}`),
			`{"data":{"user":{"id":"canary-id-42","passwordHash":"canary-hash"}}}`))
	}
	entries := Analyze(exchanges)
	e := hardeningEntry(t, entries, "user")
	if e.Hits != 500 || e.Served != 500 || e.CrossIDValues != 1 {
		t.Fatalf("scale counts = %+v", e)
	}
	rendered := fmt.Sprintf("%+v %s", e, e.Detail())
	if strings.Contains(rendered, "canary") {
		t.Fatalf("value leaked: %s", rendered)
	}
	// Deeply nested selection does not crash.
	deep := "{ a { " + strings.Repeat("b { ", 200) + "id" + strings.Repeat(" }", 200) + " } }"
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(deep, ""), `{"data":{"a":{"id":"1"}}}`),
	})
	if len(entries) != 1 || entries[0].RootField != "a" {
		t.Fatalf("deep selection = %+v", entries)
	}
}
