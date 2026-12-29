package graphql

import "testing"

// 2026-12-29 lane BJ (fourth pass): commas and a BOM are
// ignored tokens in GraphQL, so they may separate any two
// tokens — alias from ':', '...' from a fragment name,
// 'fragment'/'on' from their names, '@' from a directive,
// '$' from a variable. The reader only skipped whitespace
// at those seams, so profile , : user(...) read as two
// roots, ... , Bits as a field named Bits, and a
// comma-spelled fragment definition never expanded: the
// cross-identity serve behind them was missed or split.
func TestLaneBJ20261229dCommaAndBOMSeparators(t *testing.T) {
	userResp := `{"data":{"user":{"id":"42"}}}`
	cross := []struct{ name, query, resp string }{
		{"alias", `query { profile , : user(id: "42") { id } }`,
			`{"data":{"profile":{"id":"42"}}}`},
		{"spread and definition",
			`{ ... , Bits } fragment , Bits , on , Query { user(id: "42") { id } }`,
			userResp},
		{"inline fragment", `query { ... , on , Query { user(id: "42") { id } } }`,
			userResp},
		{"variable default",
			`query($ , id: ID! = "42" , $f: Boolean! = true) { user(id: $ , id) { id } }`,
			userResp},
		{"BOM shorthand", "\ufeff{ user(id: \"42\") { id } }", userResp},
		// Control: a comma inside a string literal is data,
		// not a separator, and still binds as the ID value.
		{"comma in string", `{ user(id: "4,2") { id } }`,
			`{"data":{"user":{"id":"4,2"}}}`},
	}
	for _, tc := range cross {
		got := Analyze(gqlExchanges(gqlReq(tc.query, ""), tc.resp, "alice", "bob"))
		if len(got) != 1 || got[0].RootField != "user" ||
			got[0].Verdict != VerdictCrossIDServed {
			t.Errorf("%s: entries = %+v, want one user cross_id_served", tc.name, got)
		}
	}
	// A comma-separated operation name still selects that
	// operation, not nothing.
	typ, roots, _, _, _ := parseDocumentNamed(
		`query , GetUser { user(id: "42") { id } } query Other { me { id } }`,
		"GetUser")
	if typ != "query" || len(roots) != 1 || roots[0].field != "user" {
		t.Fatalf("comma operation name: typ=%q roots=%+v", typ, roots)
	}
	// A directive behind a comma still gates its field: the
	// skipped user root must not be judged served.
	skipped := gqlReq(
		`{ user(id: "42") @ , skip(if: true) { id } me { id } }`, "")
	got := Analyze(gqlExchanges(skipped, `{"data":{"me":{"id":"1"}}}`, "alice"))
	if len(got) != 1 || got[0].RootField != "me" {
		t.Fatalf("comma directive entries = %+v, want only me", got)
	}
	// Control: an unspread comma-spelled fragment still
	// selects nothing.
	unused := gqlReq(
		`{ me { id } } fragment , F , on , User { passwordHash }`, "")
	got = Analyze(gqlExchanges(unused,
		`{"data":{"me":{"id":"1","passwordHash":"x"}}}`, "alice"))
	if len(got) == 1 && got[0].Verdict == VerdictSensitiveServed {
		t.Fatalf("unused comma fragment flagged sensitive: %+v", got)
	}
}
