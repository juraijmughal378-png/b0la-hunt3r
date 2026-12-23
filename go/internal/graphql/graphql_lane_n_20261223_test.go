package graphql

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/globalid"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane N (2026-12-23): inline IDs were harvested by field
// name from the whole document, so an unselected
// operation, an unspread fragment, or a same-field sibling
// alias lent its ID to a served root and fabricated a
// cross-identity serve. Error+data partial shapes with no
// real leaf were judged served.
func laneNBody(t *testing.T, query string, extra map[string]any) string {
	t.Helper()
	m := map[string]any{"query": query}
	for k, v := range extra {
		m[k] = v
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLaneNInlineIDAttribution(t *testing.T) {
	bob := ex("bob", "POST", gqlURL, 200,
		laneNBody(t, `query { invoice(id: "2") { id } }`, nil),
		`{"data":{"invoice":{"id":"2"}}}`)
	cases := map[string]models.Exchange{
		"same-field aliases": ex("alice", "POST", gqlURL, 200,
			laneNBody(t, `query { a: invoice(id: "1") { id } b: invoice(id: "2") { id } }`, nil),
			`{"data":{"a":{"id":"1"},"b":null},"errors":[{"message":"no","path":["b"]}]}`),
		"unselected operation": ex("alice", "POST", gqlURL, 200,
			laneNBody(t, `query A { invoice(id: "1") { id } } query B { invoice(id: "2") { id } }`,
				map[string]any{"operationName": "A"}),
			`{"data":{"invoice":{"id":"1"}}}`),
		"unspread fragment": ex("alice", "POST", gqlURL, 200,
			laneNBody(t, `query { invoice(id: "1") { id } } fragment F on Query { invoice(id: "2") { id } }`, nil),
			`{"data":{"invoice":{"id":"1"}}}`),
	}
	for name, alice := range cases {
		e := hardeningEntry(t, Analyze([]models.Exchange{alice, bob}), "invoice")
		if e.Verdict == VerdictCrossIDServed || e.CrossIDValues != 0 {
			t.Errorf("%s: fabricated cross serve: %+v", name, e)
		}
	}
	// Spread fragment root inline ID still attributes.
	alice := ex("alice", "POST", gqlURL, 200,
		laneNBody(t, `query { ...F } fragment F on Query { invoice(id: "2") { id } }`, nil),
		`{"data":{"invoice":{"id":"2"}}}`)
	if e := hardeningEntry(t, Analyze([]models.Exchange{alice, bob}), "invoice"); e.Verdict != VerdictCrossIDServed {
		t.Errorf("spread fragment cross missed: %+v", e)
	}
	// Nested inline ID attributes to the enclosing root,
	// like a $variable there.
	nested := func(label string) models.Exchange {
		return ex(label, "POST", gqlURL, 200,
			laneNBody(t, `query { me { invoice(id: "2") { id } } }`, nil),
			`{"data":{"me":{"invoice":{"id":"2"}}}}`)
	}
	if e := hardeningEntry(t, Analyze([]models.Exchange{nested("alice"), nested("bob")}), "me"); e.Verdict != VerdictCrossIDServed {
		t.Errorf("nested inline cross missed: %+v", e)
	}
	// Escaped inline ID is the same object ID.
	esc := ex("alice", "POST", gqlURL, 200,
		laneNBody(t, `query { invoice(id: "2") { id } }`, nil),
		`{"data":{"invoice":{"id":"2"}}}`)
	esc.RequestBody = laneNBody(t, "query { invoice(id: \"\\u0032\") { id } }", nil)
	if e := hardeningEntry(t, Analyze([]models.Exchange{esc, bob}), "invoice"); e.Verdict != VerdictCrossIDServed {
		t.Errorf("escaped inline cross missed: %+v", e)
	}
	// Directive arguments are not object references, and a
	// no-arg directive must not swallow the next field's.
	dir := ex("alice", "POST", gqlURL, 200,
		laneNBody(t, `query { invoice(id: "1") @cached { id } }`, nil),
		`{"data":{"invoice":{"id":"1"}}}`)
	if e := hardeningEntry(t, Analyze([]models.Exchange{dir, bob}), "invoice"); e.CrossIDValues != 0 {
		t.Errorf("directive shape fabricated cross: %+v", e)
	}
}

func TestLaneNGlobalIDAttributionAndDefault(t *testing.T) {
	gid, ok := globalid.Encode("Invoice", "2", globalid.AlphabetStd, true)
	if !ok {
		t.Fatal("encode")
	}
	bob := ex("bob", "POST", gqlURL, 200,
		laneNBody(t, `query { node(id: "`+gid+`") { id } }`, nil),
		`{"data":{"node":{"id":"x"}}}`)
	alice := ex("alice", "POST", gqlURL, 200,
		laneNBody(t, `query A { node(id: "x") { id } } query B { node(id: "`+gid+`") { id } }`,
			map[string]any{"operationName": "A"}),
		`{"data":{"node":{"id":"x"}}}`)
	if e := hardeningEntry(t, Analyze([]models.Exchange{alice, bob}), "node"); e.CrossGlobalIDValues != 0 {
		t.Errorf("unselected-operation global fabricated cross: %+v", e)
	}
	// A global-ID variable default counts under any name.
	alice = ex("alice", "POST", gqlURL, 200,
		laneNBody(t, `query($ref: ID = "`+gid+`") { node(id: $ref) { id } }`, nil),
		`{"data":{"node":{"id":"x"}}}`)
	if e := hardeningEntry(t, Analyze([]models.Exchange{alice, bob}), "node"); e.Verdict != VerdictGlobalIDCrossServed {
		t.Errorf("default global cross missed: %+v", e)
	}
}

func TestLaneNErrorDataPartialShapes(t *testing.T) {
	bob := ex("bob", "POST", gqlURL, 200,
		laneNBody(t, `query { invoice(id: "2") { id } }`, nil),
		`{"data":{"invoice":{"id":"2"}}}`)
	for _, resp := range []string{
		`{"data":{"invoice":{}},"errors":[{"message":"no","path":["invoice"]}]}`,
		`{"data":{"invoice":{"id":null,"__typename":"Invoice"}},"errors":[{"message":"no","path":["invoice"]}]}`,
		`{"data":{"invoice":[]},"errors":[{"message":"no","path":["invoice"]}]}`,
		`{"data":{"invoice":[null]},"errors":[{"message":"no","path":["invoice",0]}]}`,
		`{"data":{"invoice":false},"errors":[{"message":"no","path":["invoice"]}]}`,
		`{"data":{"__typename":"Query"},"errors":[{"message":"no","path":["invoice"]}]}`,
	} {
		alice := ex("alice", "POST", gqlURL, 200,
			laneNBody(t, `query { invoice(id: "2") { id } }`, nil), resp)
		e := hardeningEntry(t, Analyze([]models.Exchange{alice, bob}), "invoice")
		if e.CrossIDValues != 0 || e.Refused != 1 {
			t.Errorf("resp %s: want refused, no cross; got %+v", resp, e)
		}
	}
	// Partial serve with a real leaf stays served, and a
	// sibling root's error does not refuse an empty root.
	alice := ex("alice", "POST", gqlURL, 200,
		laneNBody(t, `query { a: invoice(id: "2") { id total } b: count }`, nil),
		`{"data":{"a":{"id":"2","total":null},"b":0},"errors":[{"message":"boom","path":["a","total"]}]}`)
	entries := Analyze([]models.Exchange{alice})
	if e := hardeningEntry(t, entries, "invoice"); e.Served != 1 {
		t.Errorf("partial serve lost: %+v", e)
	}
	if e := hardeningEntry(t, entries, "count"); e.Served != 1 {
		t.Errorf("sibling error refused empty root: %+v", e)
	}
	// nodes(ids:) returning [null] + error is a refusal.
	gid, _ := globalid.Encode("Invoice", "2", globalid.AlphabetStd, true)
	n1 := ex("alice", "POST", gqlURL, 200,
		laneNBody(t, `query { nodes(ids: ["`+gid+`"]) { id } }`, nil),
		`{"data":{"nodes":[null]},"errors":[{"message":"no","path":["nodes",0]}]}`)
	n2 := ex("bob", "POST", gqlURL, 200,
		laneNBody(t, `query { nodes(ids: ["`+gid+`"]) { id } }`, nil),
		`{"data":{"nodes":[{"id":"x"}]}}`)
	if e := hardeningEntry(t, Analyze([]models.Exchange{n1, n2}), "nodes"); e.CrossGlobalIDValues != 0 || e.Refused != 1 {
		t.Errorf("nodes [null]+error: want refused, no cross; got %+v", e)
	}
}
