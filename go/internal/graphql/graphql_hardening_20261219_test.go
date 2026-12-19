package graphql

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 adversarial hardening: identity leakage and
// splitting, unlabelled fabrication, variable-name
// leakage, sensitive-name gaps, envelope shapes (BOM,
// form, raw GraphQL, duplicate keys, batch response
// misalignment), ID shapes (variable defaults, float and
// exponent spellings, nested lists), cross-host grouping,
// and fragment attribution. Variable VALUES must never
// appear in any entry field or Detail.

func h19AllText(entries []Entry) string {
	var b strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&b, "%+v\n%s\n", e, e.Detail())
	}
	return b.String()
}

func TestH19IdentityLeakageSplittingAndUnlabelled(t *testing.T) {
	req := gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":"42"}`)
	resp := `{"data":{"user":{"id":"42"}}}`

	// Secret-shaped and email labels never print; distinct
	// secret labels stay distinct identities (cross still
	// judged), they do not merge under the placeholder.
	got := Analyze(gqlExchanges(req, resp,
		"sk-live-FAKESECRET123456", "ghp_FAKESECRET1234567890"))
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("distinct secret labels must stay distinct: %+v", got)
	}
	if text := h19AllText(got); strings.Contains(text, "FAKESECRET") {
		t.Fatalf("secret label leaked: %s", text)
	}
	got = Analyze(gqlExchanges(req, resp, "alice@example.test", "bob"))
	if text := h19AllText(got); strings.Contains(text, "alice@example.test") {
		t.Fatalf("email label leaked: %s", text)
	}

	// Case, fullwidth, bidi, soft-hyphen and Cyrillic
	// spellings of one identity are one identity — no
	// fabricated cross serve, no format chars in output.
	got = Analyze(gqlExchanges(req, resp,
		"Alice", "alice", "ａｌｉｃｅ", "alice\u202e", "alice\u00ad", "аlice"))
	if len(got) != 1 || got[0].Verdict == VerdictCrossIDServed ||
		len(got[0].ServedTo) != 1 {
		t.Fatalf("identity spellings split: %+v", got)
	}
	if text := h19AllText(got); strings.ContainsAny(text, "\u202e\u00ad") {
		t.Fatalf("format char in output: %q", text)
	}

	// An unlabelled exchange is unknown, not a second
	// identity: alice + unlabelled serving the same ID
	// must not fabricate cross_id_served.
	got = Analyze(gqlExchanges(req, resp, "alice", "", "  ", "\u200b"))
	if len(got) != 1 || got[0].Verdict == VerdictCrossIDServed {
		t.Fatalf("unlabelled fabricated cross: %+v", got)
	}
	for _, id := range got[0].ServedTo {
		if id == "" {
			t.Fatalf("empty identity listed: %+v", got[0].ServedTo)
		}
	}
	// But alice + bob + unlabelled still crosses on the
	// two named identities.
	got = Analyze(gqlExchanges(req, resp, "alice", "bob", ""))
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("named cross lost beside unlabelled: %+v", got)
	}
}

func TestH19VariableNameLeakageAndSensitiveNames(t *testing.T) {
	// Variable names are operator/attacker-controlled
	// strings: a secret-shaped or newline-bearing ID
	// variable name must not print verbatim.
	req := `{"query":"query($a: ID, $b: ID) { user(id: $a) { id } }",` +
		`"variables":{"sk-live-FAKESECRET123456_id":"42","x\nFAKE_id":"43"}}`
	resp := `{"data":{"user":{"id":"42"}}}`
	got := Analyze(gqlExchanges(req, resp, "alice", "bob"))
	if text := h19AllText(got); strings.Contains(text, "FAKESECRET") ||
		strings.Contains(text, "FAKE_id") {
		t.Fatalf("variable name leaked: %s", text)
	}

	// Sensitive field vocabulary synced with exposure /
	// fieldvis: these selected+served fields are loud.
	for _, field := range []string{
		"totp", "mnemonic", "seedPhrase", "accessKey",
		"apiSecret", "clientSecret", "idToken", "csrfToken",
		"passphrase", "passcode", "sessionId", "authorization",
		"credential", "privateKey", "refreshToken",
	} {
		q := `{ me { id ` + field + ` } }`
		r := `{"data":{"me":{"id":"1","` + field + `":"v"}}}`
		entries := Analyze(gqlExchanges(gqlReq(q, ""), r, "alice"))
		if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveServed {
			t.Fatalf("field %s not sensitive-served: %+v", field, entries)
		}
		if strings.Contains(h19AllText(entries), `"v"`) {
			t.Fatalf("field %s value leaked", field)
		}
	}
	// Lookalikes stay quiet.
	for _, field := range []string{"authority", "tokenCount", "secretary", "sessionCount"} {
		q := `{ me { id ` + field + ` } }`
		r := `{"data":{"me":{"id":"1","` + field + `":"v"}}}`
		entries := Analyze(gqlExchanges(gqlReq(q, ""), r, "alice"))
		if len(entries) == 1 && entries[0].Verdict == VerdictSensitiveServed {
			t.Fatalf("lookalike %s flagged sensitive: %+v", field, entries)
		}
	}
}

func TestH19EnvelopeShapes(t *testing.T) {
	resp := `{"data":{"user":{"id":"42"}}}`
	plain := gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":"42"}`)

	// BOM-prefixed JSON body is the same envelope.
	got := Analyze(gqlExchanges("\ufeff"+plain, resp, "alice", "bob"))
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("BOM body missed: %+v", got)
	}

	// Form-encoded GraphQL (query=...&variables=...).
	form := "query=" + "query%28%24id%3A+ID%21%29+%7B+user%28id%3A+%24id%29+%7B+id+%7D+%7D" +
		"&variables=%7B%22id%22%3A%2242%22%7D"
	got = Analyze(gqlExchanges(form, resp, "alice", "bob"))
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("form body missed: %+v", got)
	}

	// Raw application/graphql body: the query text itself.
	raw := `{ user(id: "42") { id } }`
	got = Analyze(gqlExchanges(raw, resp, "alice", "bob"))
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("raw GraphQL body missed: %+v", got)
	}
	// A REST JSON body that merely mentions a field is
	// still not GraphQL.
	got = Analyze(gqlExchanges(`{"user":"42"}`, resp, "alice", "bob"))
	if len(got) != 0 {
		t.Fatalf("REST body invented GraphQL: %+v", got)
	}

	// Duplicate envelope keys are a parser differential:
	// last-wins here, first-wins elsewhere. The ambiguous
	// envelope must not be judged served.
	dup := `{"query":"{ user(id: \"42\") { id } }","query":"{ admin { id } }"}`
	got = Analyze(gqlExchanges(dup, resp, "alice", "bob"))
	for _, e := range got {
		if e.Served > 0 || e.Verdict == VerdictCrossIDServed {
			t.Fatalf("duplicate query keys judged served: %+v", got)
		}
	}
	dupVars := `{"query":"query($id: ID!) { user(id: $id) { id } }",` +
		`"variables":{"id":"1","id":"42"}}`
	got = Analyze(gqlExchanges(dupVars, resp, "alice", "bob"))
	for _, e := range got {
		if e.Verdict == VerdictCrossIDServed {
			t.Fatalf("duplicate variable keys fabricated cross: %+v", got)
		}
	}

	// Batch request answered by a single (non-array)
	// response: the one response cannot serve both
	// operations.
	batch := `[` + gqlReq(`{ user(id: "42") { id } }`, "") + `,` +
		gqlReq(`{ post(id: "42") { id } }`, "") + `]`
	got = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batch, resp),
		ex("bob", "POST", gqlURL, 200, batch, resp),
	})
	for _, e := range got {
		if e.RootField == "post" && e.Served > 0 {
			t.Fatalf("single response served both batch ops: %+v", got)
		}
	}
}

func TestH19IDShapes(t *testing.T) {
	resp := `{"data":{"user":{"id":"42"}}}`

	// Variable default value is the ID actually sent when
	// no variables override it.
	def := gqlReq(`query($id: ID = "42") { user(id: $id) { id } }`, "")
	got := Analyze(gqlExchanges(def, resp, "alice", "bob"))
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("variable default ID missed: %+v", got)
	}

	// Float and exponent spellings are the same object as
	// the integer spelling.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: 42.0) { id } }`, ""), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ user(id: "42") { id } }`, ""), resp),
	})
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("inline float ID missed: %+v", got)
	}
	got = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200,
			gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":4.2e1}`), resp),
		ex("bob", "POST", gqlURL, 200,
			gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":"42"}`), resp),
	})
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("exponent ID spelling split: %+v", got)
	}
	// Distinct fractional IDs never collide with integers.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ user(id: 42.5) { id } }`, ""), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ user(id: "42") { id } }`, ""), resp),
	})
	if len(got) == 1 && got[0].Verdict == VerdictCrossIDServed {
		t.Fatalf("42.5 collided with 42: %+v", got)
	}

	// ID lists nested in lists / input objects.
	nested := gqlReq(`query($ids: [ID!]!) { users(ids: $ids) { id } }`,
		`{"ids":[["42"]]}`)
	nestedResp := `{"data":{"users":[{"id":"42"}]}}`
	got = Analyze(gqlExchanges(nested, nestedResp, "alice", "bob"))
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("nested ID list missed: %+v", got)
	}
}

func TestH19CrossHostAndFragmentAttribution(t *testing.T) {
	req := gqlReq(`query($id: ID!) { user(id: $id) { id } }`, `{"id":"42"}`)
	resp := `{"data":{"user":{"id":"42"}}}`

	// Same path on two different hosts is two surfaces:
	// alice on one host and bob on another serving the
	// same ID is not a cross-identity serve.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api-one.example.test/graphql", 200, req, resp),
		ex("bob", "POST", "https://api-two.example.test/graphql", 200, req, resp),
	})
	for _, e := range got {
		if e.Verdict == VerdictCrossIDServed {
			t.Fatalf("cross-host grouping fabricated cross: %+v", got)
		}
	}
	// Loopback spellings and default ports are one host.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "http://localhost:4000/graphql", 200, req, resp),
		ex("bob", "POST", "http://127.0.0.1:4000/graphql", 200, req, resp),
	})
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("loopback spellings split: %+v", got)
	}

	// A sensitive field in a fragment that is never spread
	// was not selected by the operation.
	unused := gqlReq(`{ me { id } } fragment F on User { passwordHash }`, "")
	unusedResp := `{"data":{"me":{"id":"1","passwordHash":"x"}}}`
	got = Analyze(gqlExchanges(unused, unusedResp, "alice"))
	if len(got) == 1 && got[0].Verdict == VerdictSensitiveServed {
		t.Fatalf("unused fragment flagged sensitive: %+v", got)
	}
	// Spread fragment still counts.
	used := gqlReq(`{ me { id ...F } } fragment F on User { passwordHash }`, "")
	got = Analyze(gqlExchanges(used, unusedResp, "alice"))
	if len(got) != 1 || got[0].Verdict != VerdictSensitiveServed {
		t.Fatalf("spread fragment sensitive missed: %+v", got)
	}

	// Root fields reached only through a fragment spread
	// or inline fragment are still root fields.
	fragRoot := gqlReq(`{ ...F } fragment F on Query { __schema { types { name } } }`, "")
	fragResp := `{"data":{"__schema":{"types":[]}}}`
	got = Analyze(gqlExchanges(fragRoot, fragResp, "alice"))
	if len(got) != 1 || got[0].Verdict != VerdictIntrospectionServed {
		t.Fatalf("fragment-root introspection missed: %+v", got)
	}
	inline := gqlReq(`{ ... on Query { user(id: "42") { id } } }`, "")
	got = Analyze(gqlExchanges(inline, resp, "alice", "bob"))
	if len(got) != 1 || got[0].RootField != "user" ||
		got[0].Verdict != VerdictCrossIDServed {
		t.Fatalf("inline-fragment root missed/misattributed: %+v", got)
	}

	// A root field literally named "on" is a field.
	on := gqlReq(`{ on { id } }`, "")
	onResp := `{"data":{"on":{"id":"1"}}}`
	got = Analyze(gqlExchanges(on, onResp, "alice"))
	if len(got) != 1 || got[0].RootField != "on" || got[0].Served != 1 {
		t.Fatalf("field named on lost: %+v", got)
	}
}
