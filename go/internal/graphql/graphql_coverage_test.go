package graphql

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the branches the main suite does
// not reach: every Detail verdict, rank ordering,
// endpointPath shapes, and judge branches.

func TestDetailEveryVerdict(t *testing.T) {
	cases := []struct {
		entry Entry
		want  []string
	}{
		{Entry{Operation: "query", RootField: "user", Verdict: VerdictCrossIDServed, CrossIDValues: 2, ServedTo: []string{"alice", "bob"}},
			[]string{"2 object-ID value(s)", "alice, bob", "Week 3/4 probe target"}},
		{Entry{Operation: "query", RootField: "__schema", Verdict: VerdictIntrospectionServed, ServedTo: []string{"alice"}},
			[]string{"schema introspection", "alice", "disable introspection"}},
		{Entry{Operation: "query", RootField: "user", Verdict: VerdictSensitiveServed, SensitiveFields: []string{"email", "ssn"}},
			[]string{"sensitive field(s) email, ssn", "field-level authorisation"}},
		{Entry{Operation: "mutation", RootField: "updateUser", Verdict: VerdictMutationMulti, ServedTo: []string{"alice", "bob"}},
			[]string{"mutation served to multiple identities", "own-object writes"}},
		{Entry{Operation: "query", RootField: "user", Verdict: VerdictRefusedOnly, Refused: 3},
			[]string{"every recorded attempt was refused (3)"}},
		{Entry{Operation: "query", RootField: "user", Verdict: VerdictInconclusive, Inconclusive: 2},
			[]string{"2 response(s) could not be judged"}},
		{Entry{Operation: "query", RootField: "user", Verdict: VerdictServed, ServedTo: []string{"alice"}},
			[]string{"served to alice", "no cross-identity object ID"}},
	}
	for _, tc := range cases {
		d := tc.entry.Detail()
		for _, want := range tc.want {
			if !strings.Contains(d, want) {
				t.Errorf("Detail(%+v) = %q, missing %q", tc.entry, d, want)
			}
		}
	}
}

func TestRankOrdering(t *testing.T) {
	// Two groups in one recording: cross-ID served sorts
	// before a plain serve.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`query($id: ID!) { user(id: $id) { id email } }`, `{"id":"42"}`), `{"data":{"user":{"id":"42","email":"a@x"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`query($id: ID!) { user(id: $id) { id email } }`, `{"id":"42"}`), `{"data":{"user":{"id":"42","email":"a@x"}}}`),
		ex("alice", "POST", gqlURL, 200, gqlReq(`query { profile { name } }`, ""), `{"data":{"profile":{"name":"a"}}}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	if entries[0].Verdict != VerdictCrossIDServed || entries[1].Verdict != VerdictServed {
		t.Fatalf("order=%q, %q", entries[0].Verdict, entries[1].Verdict)
	}
	// An unknown verdict ranks last (default 6, shared
	// with refused-only).
	if got := rank("something-else"); got != 6 {
		t.Fatalf("unknown rank=%d", got)
	}
	if rank(VerdictCrossIDServed) != 0 || rank(VerdictIntrospectionServed) != 1 ||
		rank(VerdictSensitiveServed) != 2 || rank(VerdictMutationMulti) != 3 ||
		rank(VerdictServed) != 4 || rank(VerdictInconclusive) != 5 ||
		rank(VerdictRefusedOnly) != 6 {
		t.Fatalf("rank order wrong")
	}
}

func TestEndpointPathShapes(t *testing.T) {
	if got := endpointPath("https://lab/graphql?x=1"); got != "/graphql" {
		t.Fatalf("path=%q", got)
	}
	// Wave 42: an unparseable URL yields "/" — never the
	// raw URL, which may carry credentials in its query.
	if got := endpointPath("://bad?token=x"); got != "/" {
		t.Fatalf("unparseable=%q", got)
	}
	if got := endpointPath(""); got != "" {
		t.Fatalf("empty=%q", got)
	}
}

func TestJudgeBranches(t *testing.T) {
	if got := judge(401, nil, "user"); got != "refused" {
		t.Fatalf("401: %q", got)
	}
	if got := judge(403, nil, "user"); got != "refused" {
		t.Fatalf("403: %q", got)
	}
	if got := judge(404, nil, "user"); got != "refused" {
		t.Fatalf("404: %q", got)
	}
	if got := judge(500, nil, "user"); got != "inconclusive" {
		t.Fatalf("500: %q", got)
	}
	if got := judge(200, "not an object", "user"); got != "inconclusive" {
		t.Fatalf("non-object: %q", got)
	}
	// Data present, root null, no errors: inconclusive.
	if got := judge(200, map[string]any{"data": map[string]any{"user": nil}}, "user"); got != "inconclusive" {
		t.Fatalf("null root: %q", got)
	}
	// Data present under an alias, no errors: served.
	if got := judge(200, map[string]any{"data": map[string]any{"u": map[string]any{"id": 1}}}, "user"); got != "served" {
		t.Fatalf("aliased root: %q", got)
	}
	// Errors with no data: refused even on 200.
	if got := judge(200, map[string]any{"errors": []any{"x"}}, "user"); got != "refused" {
		t.Fatalf("errors-only: %q", got)
	}
	// Data with errors and a null root: refused (errors
	// win over the alias scan).
	if got := judge(200, map[string]any{"data": map[string]any{"user": nil}, "errors": []any{"x"}}, "user"); got != "refused" {
		t.Fatalf("data+errors: %q", got)
	}
	// Data with no data key and no errors: inconclusive.
	if got := judge(200, map[string]any{}, "user"); got != "inconclusive" {
		t.Fatalf("empty object: %q", got)
	}
}
