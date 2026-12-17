package graphql

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func gqlExchanges(req, resp string, identities ...string) []models.Exchange {
	return gqlExchangesURL(gqlURL, req, resp, identities...)
}

func gqlExchangesURL(rawurl, req, resp string, identities ...string) []models.Exchange {
	out := []models.Exchange{}
	for _, id := range identities {
		out = append(out, ex(id, "POST", rawurl, 200, req, resp))
	}
	return out
}

// Wave 42: identity padding is one identity — never a
// fabricated cross-ID serve.
func TestWave42IdentityPadding(t *testing.T) {
	req := gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":"42"}`)
	resp := `{"data":{"user":{"id":"42"}}}`
	got := Analyze(gqlExchanges(req, resp, " alice ", "alice\nFAKE", "alice\u200b"))
	if len(got) != 1 || got[0].Verdict == VerdictCrossIDServed ||
		len(got[0].ServedTo) != 1 || got[0].ServedTo[0] != "alice" {
		t.Fatalf("entries = %+v", got)
	}
	if strings.Contains(got[0].Detail(), "\n") {
		t.Fatalf("detail injection: %q", got[0].Detail())
	}
}

// Wave 42: endpoint never carries query/fragment/raw
// URL secrets; ID segments fold so spellings group.
func TestWave42EndpointSecrets(t *testing.T) {
	req := gqlReq(`{ user(id: "1") { id } }`, "")
	resp := `{"data":{"user":{"id":"1"}}}`
	entries := Analyze(gqlExchangesURL(
		"https://api.example.test/graphql?token=sekrit42", req, resp, "alice"))
	if len(entries) != 1 || strings.Contains(entries[0].Endpoint, "sekrit42") ||
		strings.Contains(entries[0].Detail(), "sekrit42") {
		t.Fatalf("entries = %+v", entries)
	}
	if got := endpointPath("https://api.example.test?token=sekrit42"); strings.Contains(got, "sekrit42") {
		t.Fatalf("endpointPath leak: %q", got)
	}
	if got := endpointPath("://bad?token=sekrit42"); strings.Contains(got, "sekrit42") {
		t.Fatalf("endpointPath raw leak: %q", got)
	}
	a := Analyze(gqlExchangesURL("https://api.example.test/tenants/42/graphql", req, resp, "alice"))
	b := Analyze(gqlExchangesURL("https://api.example.test/tenants/43/graphql", req, resp, "bob"))
	if len(a) != 1 || len(b) != 1 || a[0].Endpoint != b[0].Endpoint {
		t.Fatalf("folding: %+v vs %+v", a, b)
	}
}

// Wave 42: envelope exactness — case-variant keys and
// trailing garbage are not GraphQL; string-encoded
// variables are; non-persisted extensions are not a
// persisted query.
func TestWave42EnvelopeShapes(t *testing.T) {
	resp := `{"data":{"user":{"id":"1"}}}`
	for _, req := range []string{
		`{"Query":"{ user(id: \"1\") { id } }"}`,
		`{"query":"{ user(id: \"1\") { id } }"} GARBAGE`,
		`{"extensions":{"tracing":true}}`,
	} {
		if entries := Analyze(gqlExchanges(req, resp, "alice")); len(entries) != 0 {
			t.Fatalf("req %s entries = %+v", req, entries)
		}
	}
	req := `{"query":"query($id: ID!) { user(id: $id) { id } }","variables":"{\"id\":\"42\"}"}`
	entries := Analyze(gqlExchanges(req, resp, "alice", "bob"))
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("string variables entries = %+v", entries)
	}
}

// Wave 42: inline ID harvesting — string contents are
// not arguments; list and nested-input IDs count;
// numeric spellings of one ID are one object.
func TestWave42InlineIDShapes(t *testing.T) {
	resp := `{"data":{"search":{"id":"1"},"nodes":[{"id":"1"}],"user":{"id":"42"}}}`
	// "id: 42" inside a string argument is prose.
	req := gqlReq(`{ search(q: "id: 42") { id } }`, "")
	entries := Analyze(gqlExchanges(req, resp, "alice", "bob"))
	if len(entries) != 1 || entries[0].Verdict == VerdictCrossIDServed {
		t.Fatalf("string-arg entries = %+v", entries)
	}
	// Inline ID list on nodes(ids:).
	req = gqlReq(`{ nodes(ids: ["7", "8"]) { id } }`, "")
	entries = Analyze(gqlExchanges(req, resp, "alice", "bob"))
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("ids list entries = %+v", entries)
	}
	// Nested input object ID.
	req = gqlReq(`{ user(filter: {id: "42"}) { id } }`, "")
	entries = Analyze(gqlExchanges(req, resp, "alice", "bob"))
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("nested input entries = %+v", entries)
	}
	// 42 vs "42" vs 42.0 are the same object.
	r1 := gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":42}`)
	r2 := gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":"42"}`)
	got := Analyze(append(gqlExchanges(r1, resp, "alice"),
		gqlExchanges(r2, resp, "bob")...))
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("numeric spelling entries = %+v", got)
	}
}

// Wave 42: document reading — variable-default objects
// and fields named query/mutation do not hijack the
// operation; unknown operationName selects nothing;
// aliased sensitive fields present under their alias.
func TestWave42DocumentShapes(t *testing.T) {
	resp := `{"data":{"user":{"id":"1","p":"sekrit42"}}}`
	req := gqlReq(`query($f: Filter = {id: 1}) { user(id: "1") { id } }`, "")
	if entries := Analyze(gqlExchanges(req, resp, "alice")); len(entries) != 1 ||
		entries[0].RootField != "user" {
		t.Fatalf("var default entries = %+v", entries)
	}
	req = gqlReq(`{ query { id } mutation { id } }`, "")
	entries := Analyze(gqlExchanges(req,
		`{"data":{"query":{"id":"1"},"mutation":{"id":"1"}}}`, "alice"))
	if len(entries) != 2 {
		t.Fatalf("keyword fields entries = %+v", entries)
	}
	for _, e := range entries {
		if e.Operation != "query" {
			t.Fatalf("keyword field operation = %+v", e)
		}
	}
	req = `{"query":"query A { me { id } }","operationName":"B"}`
	if entries := Analyze(gqlExchanges(req, `{"data":{"me":{"id":"1"}}}`, "alice")); len(entries) != 0 {
		t.Fatalf("unknown operationName entries = %+v", entries)
	}
	req = gqlReq(`{ user(id: "1") { p: password } }`, "")
	entries = Analyze(gqlExchanges(req, resp, "alice"))
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveServed {
		t.Fatalf("aliased sensitive entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "sekrit42") {
		t.Fatalf("detail leak: %q", entries[0].Detail())
	}
	// Sensitive field present but null is not served data.
	entries = Analyze(gqlExchanges(req,
		`{"data":{"user":{"p":null}}}`, "alice"))
	if len(entries) == 1 && entries[0].Verdict == VerdictSensitiveServed {
		t.Fatalf("null sensitive entries = %+v", entries)
	}
}
