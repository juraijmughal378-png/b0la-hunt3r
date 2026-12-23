package graphql

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave18bEntry(t *testing.T, entries []Entry, root string) Entry {
	t.Helper()
	for _, e := range entries {
		if e.RootField == root {
			return e
		}
	}
	t.Fatalf("no entry for root %q in %+v", root, entries)
	return Entry{}
}

// Wave 18B: an inline fragment without a type condition
// (optionally carrying a directive) is valid GraphQL and
// its fields sit at the depth it appears — a root field
// reached only through one is still a root field.
func TestWave18BInlineFragmentNoTypeCondition(t *testing.T) {
	resp := `{"data":{"user":{"id":"42"}}}`
	for name, q := range map[string]string{
		"bare":      `{ ... { user(id: "42") { id } } }`,
		"directive": `query($f: Boolean!) { ... @include(if: $f) { user(id: "42") { id } } }`,
	} {
		vars := ""
		if name == "directive" {
			vars = `{"f":true}`
		}
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(q, vars), resp),
			ex("bob", "POST", gqlURL, 200, gqlReq(q, vars), resp),
		})
		e := wave18bEntry(t, entries, "user")
		if e.Verdict != VerdictCrossIDServed || e.Served != 2 {
			t.Errorf("%s: entry = %+v, want cross_id_served served=2", name, e)
		}
	}
}

// Wave 18B: a global ID that was only ever refused must
// not become "served" because a different, plain request
// to the same root field was served. The observed global
// surface (values/types) is still inventoried.
func TestWave18BGlobalServedRequiresServedGlobal(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200,
			gqlReq(`query($id: ID!) { node(id: $id) { id } }`, `{"id":"`+gidUser42+`"}`),
			`{"data":{"node":null},"errors":[{"message":"no"}]}`),
		ex("bob", "POST", gqlURL, 200,
			gqlReq(`query { node { id } }`, ""),
			`{"data":{"node":{"id":"x"}}}`),
	})
	e := wave18bEntry(t, entries, "node")
	if e.Verdict == VerdictNodeGlobalIDServed || e.Verdict == VerdictGlobalIDServed {
		t.Errorf("refused global judged served: %+v", e)
	}
	if e.GlobalIDValues != 1 || e.Served != 1 || e.Refused != 1 {
		t.Errorf("global surface/counts lost: %+v", e)
	}
	// Control: the same global ID actually served still
	// earns the node verdict.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200,
			gqlReq(`query($id: ID!) { node(id: $id) { id } }`, `{"id":"`+gidUser42+`"}`),
			`{"data":{"node":{"id":"x"}}}`),
	})
	if e := wave18bEntry(t, entries, "node"); e.Verdict != VerdictNodeGlobalIDServed {
		t.Errorf("served global verdict = %+v", e)
	}
}

// Wave 18B: ID variable spellings ID/Id/IDs/IDS and a
// list value under a singular id name are object IDs;
// a non-null list type default ([ID!]! = [...]) is a
// default like any other.
func TestWave18BIDNameAndDefaultShapes(t *testing.T) {
	userResp := `{"data":{"user":{"id":"42"}}}`
	usersResp := `{"data":{"users":[{"id":"42"}]}}`
	cases := []struct {
		root, query, vars, resp string
	}{
		{"user", `query($ID: ID!) { user(id: $ID) { id } }`, `{"ID":"42"}`, userResp},
		{"user", `query($Id: ID!) { user(id: $Id) { id } }`, `{"Id":"42"}`, userResp},
		{"users", `query($IDs: [ID!]!) { users(ids: $IDs) { id } }`, `{"IDs":["42"]}`, usersResp},
		{"users", `query($IDS: [ID!]!) { users(ids: $IDS) { id } }`, `{"IDS":["42"]}`, usersResp},
		{"users", `query($id: [ID!]!) { users(ids: $id) { id } }`, `{"id":["42"]}`, usersResp},
		{"users", `query($ids: [ID!]! = ["42"]) { users(ids: $ids) { id } }`, "", usersResp},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(tc.query, tc.vars), tc.resp),
			ex("bob", "POST", gqlURL, 200, gqlReq(tc.query, tc.vars), tc.resp),
		})
		if e := wave18bEntry(t, entries, tc.root); e.Verdict != VerdictCrossIDServed {
			t.Errorf("%s vars=%s verdict = %+v, want cross_id_served", tc.query, tc.vars, e)
		}
	}
	// Inert lookalikes stay quiet: "valid" is not an ID name.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`query($valid: String) { user(note: $valid) { id } }`, `{"valid":"42"}`), userResp),
		ex("bob", "POST", gqlURL, 200, gqlReq(`query($valid: String) { user(note: $valid) { id } }`, `{"valid":"42"}`), userResp),
	})
	if e := wave18bEntry(t, entries, "user"); e.Verdict == VerdictCrossIDServed {
		t.Errorf("valid fabricated a cross serve: %+v", e)
	}
}

// Wave 18B: a variable ID belongs to the root field(s)
// whose subtree actually uses the variable. A sibling root
// that never references $id must not inherit its cross
// serve; an input-object variable attributes by its
// top-level name ($input carrying {id: ...}).
func TestWave18BVariableIDAttributionPerRoot(t *testing.T) {
	resp := `{"data":{"user":{"id":"42"},"profile":{"name":"x"}}}`
	q := `query($id: ID!) { user(id: $id) { id } profile { name } }`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
	})
	if e := wave18bEntry(t, entries, "user"); e.Verdict != VerdictCrossIDServed {
		t.Errorf("user verdict = %+v, want cross", e)
	}
	if e := wave18bEntry(t, entries, "profile"); e.Verdict == VerdictCrossIDServed || e.CrossIDValues != 0 {
		t.Errorf("profile inherited $id cross serve: %+v", e)
	}

	q = `query($input: In!) { user(input: $input) { id } profile { name } }`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"input":{"id":"42"}}`), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, `{"input":{"id":"42"}}`), resp),
	})
	if e := wave18bEntry(t, entries, "user"); e.Verdict != VerdictCrossIDServed {
		t.Errorf("input-object user verdict = %+v, want cross", e)
	}
	if e := wave18bEntry(t, entries, "profile"); e.Verdict == VerdictCrossIDServed {
		t.Errorf("profile inherited $input cross serve: %+v", e)
	}

	// A root reached through a fragment spread keeps its
	// variable attribution; the sibling still does not.
	q = `query($id: ID!) { ...F profile { name } } fragment F on Query { user(id: $id) { id } }`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
	})
	if e := wave18bEntry(t, entries, "user"); e.Verdict != VerdictCrossIDServed {
		t.Errorf("fragment-root user verdict = %+v, want cross", e)
	}
	if e := wave18bEntry(t, entries, "profile"); e.Verdict == VerdictCrossIDServed {
		t.Errorf("profile inherited fragment $id cross serve: %+v", e)
	}

	// A global ID in a variable used by one root only must
	// not mark the sibling root as global-served either.
	q = `query($ref: ID!) { node(id: $ref) { id } profile { name } }`
	gresp := `{"data":{"node":{"id":"x"},"profile":{"name":"x"}}}`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"ref":"`+gidUser42+`"}`), gresp),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, `{"ref":"`+gidUser42+`"}`), gresp),
	})
	if e := wave18bEntry(t, entries, "profile"); e.GlobalIDValues != 0 ||
		e.Verdict == VerdictGlobalIDCrossServed || e.Verdict == VerdictGlobalIDServed {
		t.Errorf("profile inherited global ID: %+v", e)
	}
	if e := wave18bEntry(t, entries, "node"); e.Verdict != VerdictGlobalIDCrossServed {
		t.Errorf("node verdict = %+v, want global cross", e)
	}
}
