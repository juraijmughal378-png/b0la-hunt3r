package graphql

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, req, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, RequestBody: req, ResponseBody: resp}
}

func gqlReq(query, vars string) string {
	if vars == "" {
		vars = "{}"
	}
	return `{"query":` + quote(query) + `,"variables":` + vars + `}`
}

func quote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return `"` + r.Replace(s) + `"`
}

const gqlURL = "http://127.0.0.1:4000/graphql"

func TestCrossIDServedIsLoudest(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`query($id: ID!) { user(id: $id) { id email } }`, `{"id":"42"}`), `{"data":{"user":{"id":"42","email":"a@x"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`query($id: ID!) { user(id: $id) { id email } }`, `{"id":"42"}`), `{"data":{"user":{"id":"42","email":"a@x"}}}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].CrossIDValues != 1 || len(entries[0].ServedTo) != 2 {
		t.Fatalf("cross/served = %d/%v", entries[0].CrossIDValues, entries[0].ServedTo)
	}
	if !strings.Contains(entries[0].Detail(), "not a finding") {
		t.Fatalf("detail must not claim a finding: %s", entries[0].Detail())
	}
}

func TestDifferentIDsPerIdentityIsQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: "1") { id } }`, ""), `{"data":{"user":{"id":"1"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ user(id: "2") { id } }`, ""), `{"data":{"user":{"id":"2"}}}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestGraphQLErrorsOn200AreRefusal(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: "42") { id } }`, ""), `{"data":{"user":{"id":"42"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ user(id: "42") { id } }`, ""), `{"data":{"user":null},"errors":[{"message":"forbidden"}]}`),
	})
	if len(entries) != 1 || entries[0].Verdict == VerdictCrossIDServed {
		t.Fatalf("200+errors must not count as served: %+v", entries)
	}
	if entries[0].Refused != 1 || entries[0].Served != 1 {
		t.Fatalf("served/refused = %d/%d", entries[0].Served, entries[0].Refused)
	}
}

func TestIntrospectionServed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ __schema { types { name } } }`, ""), `{"data":{"__schema":{"types":[]}}}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictIntrospectionServed || !entries[0].Introspection {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSensitiveFieldServed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ me { id passwordHash api_key } }`, ""), `{"data":{"me":{"id":"1","passwordHash":"x","api_key":"y"}}}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveServed {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries[0].SensitiveFields) != 2 {
		t.Fatalf("sensitive = %v", entries[0].SensitiveFields)
	}
}

func TestMutationMultiIdentity(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`mutation { updateProfile(name: "a") { id } }`, ""), `{"data":{"updateProfile":{"id":"1"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`mutation { updateProfile(name: "b") { id } }`, ""), `{"data":{"updateProfile":{"id":"2"}}}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMutationMulti {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestBatchedOperations(t *testing.T) {
	req := `[` + gqlReq(`{ user(id: "7") { id } }`, "") + `,` + gqlReq(`{ __type(name: "User") { name } }`, "") + `]`
	resp := `[{"data":{"user":{"id":"7"}}},{"data":{"__type":{"name":"User"}}}]`
	entries := Analyze([]models.Exchange{ex("alice", "POST", gqlURL, 200, req, resp)})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Verdict != VerdictIntrospectionServed {
		t.Fatalf("loudest first, got %+v", entries)
	}
}

func TestGetQueryParam(t *testing.T) {
	u := gqlURL + `?query=%7B+me+%7B+id+%7D+%7D`
	entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200, "", `{"data":{"me":{"id":"1"}}}`)})
	if len(entries) != 1 || entries[0].RootField != "me" || entries[0].Verdict != VerdictServed {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestPersistedQueryInconclusive(t *testing.T) {
	req := `{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}`
	entries := Analyze([]models.Exchange{ex("alice", "POST", gqlURL, 200, req, `{"data":{"me":{"id":"1"}}}`)})
	if len(entries) != 1 || entries[0].Operation != "persisted" || entries[0].Verdict != VerdictInconclusive {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNonGraphQLIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/users/42", 200, "", `{"id":42}`),
		ex("alice", "POST", "http://127.0.0.1:3000/api/login", 200, `{"email":"a@x"}`, `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAliasAndFragmentParsing(t *testing.T) {
	q := `query GetUser($userId: ID!) { profile: user(id: $userId) { ...Bits } } fragment Bits on User { id email }`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"userId":"9"}`), `{"data":{"profile":{"id":"9"}}}`),
	})
	if len(entries) != 1 || entries[0].RootField != "user" {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries[0].IDVariables) != 1 || entries[0].IDVariables[0] != "userId" {
		t.Fatalf("id vars = %v", entries[0].IDVariables)
	}
}

func TestRefusedOnlyAndNestedIDVariables(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", gqlURL, 403, gqlReq(`mutation($input: In!) { deletePost(input: $input) { id } }`, `{"input":{"post_id":123}}`), `{"errors":[{"message":"no"}]}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictRefusedOnly {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries[0].IDVariables) != 1 || entries[0].IDVariables[0] != "post_id" {
		t.Fatalf("id vars = %v", entries[0].IDVariables)
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDirectiveAndVariableDefaultsNotFields(t *testing.T) {
	q := `query($id: ID! = "5", $show: Boolean! = true) { user(id: $id) { id email @include(if: $show) } }`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"id":"5"}`), `{"data":{"user":{"id":"5","email":"a@x"}}}`),
	})
	if len(entries) != 1 || entries[0].RootField != "user" || entries[0].Verdict != VerdictServed {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSubscriptionOperation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`subscription { messageAdded(roomId: "3") { id text } }`, ""), `{"data":{"messageAdded":{"id":"1","text":"hi"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`subscription { messageAdded(roomId: "3") { id text } }`, ""), `{"data":{"messageAdded":{"id":"1","text":"hi"}}}`),
	})
	if len(entries) != 1 || entries[0].Operation != "subscription" || entries[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestUnparseableResponseInconclusive(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ me { id } }`, ""), `<html>proxy error</html>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInconclusive {
		t.Fatalf("entries = %+v", entries)
	}
}
