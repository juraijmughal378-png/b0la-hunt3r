package graphql

// Adversarial lane F 2026-12-30: fragment spreads under a
// directive-skipped field, global-ID local spelling
// variants, and duplicate-key differentials (arguments,
// input fields, fragment/operation/variable definitions,
// GET/form parameters, response keys). Each fabricated a
// cross-identity serve or hid a real one. Failing-first;
// positive controls pin the genuine shapes still crossing.

import (
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func laneFNoCross(t *testing.T, name string, entries []Entry) {
	t.Helper()
	for _, e := range entries {
		if e.CrossIDValues != 0 || e.CrossGlobalIDValues != 0 ||
			e.Verdict == VerdictCrossIDServed ||
			e.Verdict == VerdictGlobalIDCrossServed {
			t.Errorf("%s: fabricated cross: %+v", name, e)
		}
	}
}

func laneFCross(t *testing.T, name string, entries []Entry, root string) {
	t.Helper()
	e := hardeningEntry(t, entries, root)
	if e.CrossIDValues == 0 && e.CrossGlobalIDValues == 0 {
		t.Errorf("%s: genuine cross lost: %+v", name, e)
	}
}

// A fragment spread inside a directive-skipped field never
// executes: its $id, inline ID and sensitive fields must
// not lend themselves to the enclosing root.
func TestLaneF20261230SpreadUnderSkippedField(t *testing.T) {
	resp := `{"data":{"me":{"id":"me"}}}`
	queries := map[string]string{
		"variable": `query($id: ID!) { me { profile @skip(if: true) { ...F } id } } fragment F on Profile { invoice(id: $id) { id } }`,
		"inline":   `query { me { profile @skip(if: true) { ...F } id } } fragment F on Profile { invoice(id: "2") { id } }`,
		"include":  `query($id: ID!) { me { profile @include(if: false) { ...F } id } } fragment F on Profile { invoice(id: $id) { id } }`,
	}
	for name, q := range queries {
		vars := `{"id":"2"}`
		if name == "inline" {
			vars = `{}`
		}
		laneFNoCross(t, name, Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(q, vars), resp),
			ex("bob", "POST", gqlURL, 200, gqlReq(q, vars), resp),
		}))
	}
	// Skipped root beside a kept root: the sole-kept-root
	// shortcut must not inherit the skipped spread's $id.
	q := `query($id: ID!) { me @skip(if: true) { ...F } profile { id } } fragment F on User { invoice(id: $id) { id } }`
	laneFNoCross(t, "skipped root spread", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"id":"2"}`), `{"data":{"profile":{"id":"p"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, `{"id":"2"}`), `{"data":{"profile":{"id":"p"}}}`),
	}))
	// Sensitive field only in the skipped spread.
	q = `query { me { profile @skip(if: true) { ...F } id } } fragment F on Profile { passwordHash }`
	for _, e := range Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, ""),
			`{"data":{"me":{"id":"me","passwordHash":"x"}}}`),
	}) {
		if e.Verdict == VerdictSensitiveServed {
			t.Errorf("skipped spread sensitive flagged: %+v", e)
		}
	}
	// Positive control: the same spread unskipped crosses.
	q = `query($id: ID!) { me { profile { ...F } id } } fragment F on Profile { invoice(id: $id) { id } }`
	laneFCross(t, "unskipped spread", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"id":"2"}`), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, `{"id":"2"}`), resp),
	}), "me")
}

// User:042, User:+42 and User: 42 resolve to the same
// object as User:42 on integer-keyed resolvers, exactly
// like the plain-ID spellings canonicalNumericID already
// equates; the cross-serve and type confusion must not
// hide behind the spelling. Dialects stay distinct.
func TestLaneF20261230GlobalIDLocalSpelling(t *testing.T) {
	b64 := func(s string) string {
		return base64.StdEncoding.EncodeToString([]byte(s))
	}
	node := `query($id: ID!) { node(id: $id) { id } }`
	resp := `{"data":{"node":{"id":"x"}}}`
	for _, pair := range [][2]string{
		{"User:42", "User:042"},
		{"User:42", "User:+42"},
		{"User:42", "User: 42"},
		{"User:42", "User:42 "},
		{"gid://lab/User/42", "gid://lab/User/042"},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(node, `{"id":"`+b64(pair[0])+`"}`), resp),
			ex("bob", "POST", gqlURL, 200, gqlReq(node, `{"id":"`+pair[1]+`"}`), resp),
		})
		// First of each pair is base64 except the gid pair,
		// whose first value must ride raw.
		if pair[0] == "gid://lab/User/42" {
			entries = Analyze([]models.Exchange{
				ex("alice", "POST", gqlURL, 200, gqlReq(node, `{"id":"`+pair[0]+`"}`), resp),
				ex("bob", "POST", gqlURL, 200, gqlReq(node, `{"id":"`+pair[1]+`"}`), resp),
			})
		} else {
			entries = Analyze([]models.Exchange{
				ex("alice", "POST", gqlURL, 200, gqlReq(node, `{"id":"`+b64(pair[0])+`"}`), resp),
				ex("bob", "POST", gqlURL, 200, gqlReq(node, `{"id":"`+b64(pair[1])+`"}`), resp),
			})
		}
		e := hardeningEntry(t, entries, "node")
		if e.Verdict != VerdictGlobalIDCrossServed ||
			e.CrossGlobalIDValues != 1 || e.GlobalIDValues != 1 {
			t.Errorf("%s vs %s: %+v, want one cross-served global ID",
				pair[0], pair[1], e)
		}
	}
	// Type confusion across a spelling variant.
	e := hardeningEntry(t, Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(node, `{"id":"`+b64("User:042")+`"}`), resp),
		ex("alice", "POST", gqlURL, 200, gqlReq(node, `{"id":"`+b64("Order:42")+`"}`), resp),
	}), "node")
	if e.TypeConfusionLocals != 1 {
		t.Errorf("confusion across spelling: %+v", e)
	}
	// BOM / NBSP spellings of the base64 itself decode on
	// lax resolvers (Node/Ruby/Python ignore them).
	for _, v := range []string{"\ufeffVXNlcjo0Mg==", "VXNlcjo0Mg==\u00a0"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(node, `{"id":"VXNlcjo0Mg=="}`), resp),
			ex("bob", "POST", gqlURL, 200, gqlReq(node, `{"id":`+quote(v)+`}`), resp),
		})
		e := hardeningEntry(t, entries, "node")
		if e.CrossGlobalIDValues != 1 {
			t.Errorf("whitespace spelling %q: %+v", v, e)
		}
	}
	// Control: gid vs base64 of the same type+local, and a
	// genuinely different local, never equate.
	laneFNoCross(t, "gid vs base64 spelling", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(node, `{"id":"gid://lab/User/42"}`), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(node, `{"id":"`+b64("User:42")+`"}`), resp),
	}))
	laneFNoCross(t, "different local", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(node, `{"id":"`+b64("User:42")+`"}`), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(node, `{"id":"`+b64("User:43")+`"}`), resp),
	}))
}

// Duplicate keys are parser differentials wherever they
// ride: a last-wins server and a first-wins server execute
// different objects from the same recording, so the
// inventory must not judge through the ambiguous spelling.
func TestLaneF20261230DuplicateKeys(t *testing.T) {
	resp := `{"data":{"invoice":{"id":"x"}}}`
	// Duplicate argument name: last-wins executes 2 vs 3.
	laneFNoCross(t, "duplicate argument", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ invoice(id: "1", id: "2") { id } }`, ""), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ invoice(id: "1", id: "3") { id } }`, ""), resp),
	}))
	// Duplicate input-object field.
	laneFNoCross(t, "duplicate input field", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ invoices(filter: {id: "1", id: "2"}) { id } }`, ""), `{"data":{"invoices":{"id":"x"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ invoices(filter: {id: "1", id: "3"}) { id } }`, ""), `{"data":{"invoices":{"id":"x"}}}`),
	}))
	// Control: the same leaf name in two different input
	// objects is ordinary and still crosses.
	laneFCross(t, "nested same leaf", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ invoices(a: {id: "1"}, b: {id: "2"}) { id } }`, ""), `{"data":{"invoices":{"id":"x"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ invoices(a: {id: "1"}, b: {id: "2"}) { id } }`, ""), `{"data":{"invoices":{"id":"x"}}}`),
	}), "invoices")
	// Duplicate fragment definitions with different bodies.
	q := `{ ...F } fragment F on Query { me { id } } fragment F on Query { invoice(id: "2") { id } }`
	laneFNoCross(t, "duplicate fragment definition", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, ""), `{"data":{"me":{"id":"me"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, ""), `{"data":{"me":{"id":"me"}}}`),
	}))
	// Control: identical duplicate definitions still cross.
	q = `{ ...F } fragment F on Query { invoice(id: "2") { id } } fragment F on Query { invoice(id: "2") { id } }`
	laneFCross(t, "identical duplicate fragment", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, ""), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, ""), resp),
	}), "invoice")
	// Duplicate operation name, selected.
	q = `query Q { invoice(id: "2") { id } } query Q { me { id } }`
	body := `{"query":` + quote(q) + `,"operationName":"Q","variables":{}}`
	laneFNoCross(t, "duplicate operation name", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, body, `{"data":{"me":{"id":"me"}}}`),
		ex("bob", "POST", gqlURL, 200, body, `{"data":{"me":{"id":"me"}}}`),
	}))
	// Duplicate variable definition defaults.
	laneFNoCross(t, "duplicate variable definition", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`query($id: ID! = "1", $id: ID! = "2") { invoice(id: $id) { id } }`, ""), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(`query($id: ID! = "1", $id: ID! = "3") { invoice(id: $id) { id } }`, ""), resp),
	}))
	// Control: a single default still crosses.
	laneFCross(t, "single variable default", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`query($id: ID! = "2") { invoice(id: $id) { id } }`, ""), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(`query($id: ID! = "2") { invoice(id: $id) { id } }`, ""), resp),
	}), "invoice")
	// Duplicate GET query parameter with different values.
	u := gqlURL + "?query=" + url.QueryEscape(`{ invoice(id: "2") { id } }`) +
		"&query=" + url.QueryEscape(`{ me { id } }`)
	laneFNoCross(t, "duplicate GET query param", Analyze([]models.Exchange{
		ex("alice", "GET", u, 200, "", resp),
		ex("bob", "GET", u, 200, "", resp),
	}))
	// Duplicate form variables parameter.
	form := "query=" + url.QueryEscape(`query($id: ID!) { invoice(id: $id) { id } }`) +
		"&variables=" + url.QueryEscape(`{"id":"2"}`) +
		"&variables=" + url.QueryEscape(`{"id":"3"}`)
	laneFNoCross(t, "duplicate form variables", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, form, resp),
		ex("bob", "POST", gqlURL, 200, form, resp),
	}))
	// Control: same-value duplicate GET parameter crosses.
	u = gqlURL + "?query=" + url.QueryEscape(`{ invoice(id: "2") { id } }`) +
		"&query=" + url.QueryEscape(`{ invoice(id: "2") { id } }`)
	laneFCross(t, "same-value duplicate GET param", Analyze([]models.Exchange{
		ex("alice", "GET", u, 200, "", resp),
		ex("bob", "GET", u, 200, "", resp),
	}), "invoice")
	// Duplicate response key naming different fields, and
	// the same field with different arguments.
	laneFNoCross(t, "duplicate response key fields", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ x: me { id } x: invoice(id: "1") { id } }`, ""), `{"data":{"x":{"id":"me"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ x: me { id } x: invoice(id: "1") { id } }`, ""), `{"data":{"x":{"id":"me"}}}`),
	}))
	laneFNoCross(t, "duplicate response key args", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(`{ x: invoice(id: "1") { id } x: invoice(id: "2") { id } }`, ""), `{"data":{"x":{"id":"x"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(`{ x: invoice(id: "1") { id } x: invoice(id: "3") { id } }`, ""), `{"data":{"x":{"id":"x"}}}`),
	}))
	// Control: same field and arguments merged through a
	// fragment is one execution and still crosses.
	q = `{ user(id: "1") { id } ...F } fragment F on Query { user(id: "1") { name } }`
	laneFCross(t, "merged same field fragment", Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, ""), `{"data":{"user":{"id":"1","name":"a"}}}`),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, ""), `{"data":{"user":{"id":"1","name":"a"}}}`),
	}), "user")
}
