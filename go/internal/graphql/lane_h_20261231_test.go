package graphql

// Lane H 2026-12-31: refused-row honesty in Detail (a
// hand-built row whose counts say "refused" must not
// narrate a serve), fragment-spread directives, duplicate
// fragment definitions, and partial-error root attribution.
// Failing-first for the Detail guards; positive controls
// pin the genuine served/cross shapes still narrating.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A refused row must never narrate a serve, whatever
// verdict label it carries: cross/sensitive/type-confusion
// claims need served evidence, not only a count or a field
// name, and refused_only must yield to ServedTo evidence.
func TestLaneH20261231DetailRefusedRowHonesty(t *testing.T) {
	refused := Entry{
		Operation: "query", RootField: "user",
		Refused: 2, Hits: 2,
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Entry)
		banned string
	}{
		{"cross count, no serve", func(e *Entry) {
			e.Verdict = VerdictCrossIDServed
			e.CrossIDValues = 1
		}, "served to multiple identities"},
		{"global cross count, no serve", func(e *Entry) {
			e.Verdict = VerdictGlobalIDCrossServed
			e.CrossGlobalIDValues = 1
			e.GlobalIDTypes = []string{"Document"}
		}, "served to multiple identities"},
		{"sensitive field, no serve", func(e *Entry) {
			e.Verdict = VerdictSensitiveServed
			e.SensitiveFields = []string{"passwordHash"}
		}, "present in served data"},
		{"type confusion, no serve", func(e *Entry) {
			e.Verdict = VerdictTypeConfusion
			e.TypeConfusionLocals = 1
			e.GlobalIDTypes = []string{"Document", "User"}
		}, "served under multiple"},
	} {
		e := refused
		tc.mutate(&e)
		if d := e.Detail(); strings.Contains(d, tc.banned) {
			t.Errorf("%s: refused row narrated a serve: %q", tc.name, d)
		}
	}
	// refused_only beside ServedTo evidence is a
	// contradiction: the serve wins the narration.
	e := refused
	e.Verdict = VerdictRefusedOnly
	e.ServedTo = []string{"alice"}
	if d := e.Detail(); strings.Contains(d, "every recorded attempt was refused") {
		t.Errorf("refused_only with ServedTo narrated refusal-only: %q", d)
	}
	// Positive controls: genuine evidence still narrates.
	e = Entry{Operation: "query", RootField: "user",
		Verdict: VerdictCrossIDServed, CrossIDValues: 1,
		Served: 2, ServedTo: []string{"alice", "bob"}, Hits: 2}
	if d := e.Detail(); !strings.Contains(d, "served to multiple identities") {
		t.Errorf("genuine cross lost its narration: %q", d)
	}
	e = Entry{Operation: "query", RootField: "user",
		Verdict: VerdictRefusedOnly, Refused: 2, Hits: 2}
	if d := e.Detail(); !strings.Contains(d, "every recorded attempt was refused") {
		t.Errorf("genuine refused-only lost its narration: %q", d)
	}
	e = Entry{Operation: "query", RootField: "user",
		Verdict: VerdictSensitiveServed, Served: 1,
		SensitiveFields: []string{"passwordHash"}, Hits: 1}
	if d := e.Detail(); !strings.Contains(d, "present in served data") {
		t.Errorf("genuine sensitive serve lost its narration: %q", d)
	}
}

// A directive on the spread itself (@skip/@include on
// ...F or an inline fragment) gates everything inside it,
// exactly like a directive on the enclosing field.
func TestLaneH20261231SpreadDirectiveGates(t *testing.T) {
	resp := `{"data":{"user":{"id":"42"}}}`
	for name, q := range map[string]string{
		"spread skip":    `query($id:ID!){...F @skip(if:true)} fragment F on Query{user(id:$id){id}}`,
		"spread include": `query($id:ID!){...F @include(if:false)} fragment F on Query{user(id:$id){id}}`,
		"inline skip":    `query($id:ID!){... on Query @skip(if:true){user(id:$id){id}}}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
			ex("bob", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
		})
		for _, e := range entries {
			if e.CrossIDValues != 0 || e.Verdict == VerdictCrossIDServed {
				t.Errorf("%s: gated spread fabricated a cross: %+v", name, e)
			}
		}
	}
	// Positive control: ungated spread still crosses.
	q := `query($id:ID!){...F} fragment F on Query{user(id:$id){id}}`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
	})
	if e := hardeningEntry(t, entries, "user"); e.CrossIDValues == 0 {
		t.Errorf("ungated spread lost its cross: %+v", e)
	}
}

// Duplicate fragment definitions with different bodies are
// a first-wins/last-wins differential: neither body may be
// judged, in either order.
func TestLaneH20261231DuplicateFragmentDefinitions(t *testing.T) {
	resp := `{"data":{"user":{"id":"42"}}}`
	for name, q := range map[string]string{
		"user first":    `query($id:ID!){...F} fragment F on Query{user(id:$id){id}} fragment F on Query{profile{id}}`,
		"profile first": `query($id:ID!){...F} fragment F on Query{profile{id}} fragment F on Query{user(id:$id){id}}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
			ex("bob", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
		})
		for _, e := range entries {
			if e.CrossIDValues != 0 {
				t.Errorf("%s: duplicate fragment fabricated a cross: %+v", name, e)
			}
		}
	}
}

// Partial errors attribute per root field: the refused
// root stays refused_only beside a served sibling, and a
// served root is not tainted by a sibling's error.
func TestLaneH20261231PartialErrorAttribution(t *testing.T) {
	q := `query($id:ID!){user(id:$id){id} profile{id}}`
	resp := `{"data":{"user":null,"profile":{"id":"p"}},"errors":[{"message":"no","path":["user"]}]}`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
	})
	if e := hardeningEntry(t, entries, "user"); e.Verdict != VerdictRefusedOnly || e.CrossIDValues != 0 {
		t.Errorf("refused root beside served sibling: %+v", e)
	}
	if e := hardeningEntry(t, entries, "profile"); e.Served != 2 {
		t.Errorf("served sibling tainted by refused root: %+v", e)
	}
	// Positive control: both roots served, same ID crosses.
	resp = `{"data":{"user":{"id":"42"},"profile":{"id":"p"}}}`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
		ex("bob", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
	})
	if e := hardeningEntry(t, entries, "user"); e.CrossIDValues == 0 {
		t.Errorf("genuine cross beside sibling lost: %+v", e)
	}
}

// Duplicate response "data" keys are a differential in
// either order: neither spelling may be judged served.
func TestLaneH20261231DuplicateDataKeys(t *testing.T) {
	q := `query($id:ID!){user(id:$id){id}}`
	for name, resp := range map[string]string{
		"null first": `{"data":null,"data":{"user":{"id":"42"}}}`,
		"data first": `{"data":{"user":{"id":"42"}},"data":null}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
			ex("bob", "POST", gqlURL, 200, gqlReq(q, `{"id":"42"}`), resp),
		})
		for _, e := range entries {
			if e.Served != 0 || e.CrossIDValues != 0 {
				t.Errorf("%s: duplicate data key judged served: %+v", name, e)
			}
		}
	}
}

// Aliased/fragmented introspection and sensitive fields
// are still inventory, and a batch mixing a refused and
// a served element counts both outcomes honestly.
func TestLaneH20261231AliasFragmentAndBatchHonesty(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200,
			gqlReq(`query{s:__schema{types{name}}}`, `{}`),
			`{"data":{"s":{"types":[]}}}`),
	})
	if e := hardeningEntry(t, entries, "__schema"); e.Verdict != VerdictIntrospectionServed {
		t.Errorf("aliased __schema missed: %+v", e)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200,
			gqlReq(`query{me{p:passwordHash}}`, `{}`),
			`{"data":{"me":{"p":"x"}}}`),
	})
	if e := hardeningEntry(t, entries, "me"); e.Verdict != VerdictSensitiveServed {
		t.Errorf("aliased sensitive field missed: %+v", e)
	}
	q := `query($id:ID!){user(id:$id){id}}`
	batch := "[" + gqlReq(q, `{"id":"42"}`) + "," + gqlReq(q, `{"id":"42"}`) + "]"
	bresp := `[{"data":{"user":null},"errors":[{"message":"no","path":["user"]}]},{"data":{"user":{"id":"42"}}}]`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batch, bresp),
		ex("bob", "POST", gqlURL, 200, batch, bresp),
	})
	e := hardeningEntry(t, entries, "user")
	if e.Served != 2 || e.Refused != 2 || e.CrossIDValues == 0 {
		t.Errorf("batch refused+served miscounted: %+v", e)
	}
}

// operationName selects the named operation: the
// unselected operation's ID must not lend itself to the
// selected one, and an unknown operationName judges
// nothing.
func TestLaneH20261231OperationNameSelection(t *testing.T) {
	doc := `query A($id:ID!){user(id:$id){id}} query B{profile{id}}`
	mkReq := func(opName string) string {
		return `{"query":"` + doc + `","operationName":"` + opName +
			`","variables":{"id":"42"}}`
	}
	resp := `{"data":{"profile":{"id":"p"}}}`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, mkReq("B"), resp),
		ex("bob", "POST", gqlURL, 200, mkReq("B"), resp),
	})
	for _, e := range entries {
		if e.RootField == "user" || e.CrossIDValues != 0 {
			t.Errorf("unselected operation judged: %+v", e)
		}
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, mkReq("Nope"), resp),
		ex("bob", "POST", gqlURL, 200, mkReq("Nope"), resp),
	})
	for _, e := range entries {
		if e.CrossIDValues != 0 || e.Served != 0 {
			t.Errorf("unknown operationName judged served: %+v", e)
		}
	}
	// Positive control: selecting A crosses.
	respA := `{"data":{"user":{"id":"42"}}}`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, mkReq("A"), respA),
		ex("bob", "POST", gqlURL, 200, mkReq("A"), respA),
	})
	if e := hardeningEntry(t, entries, "user"); e.CrossIDValues == 0 {
		t.Errorf("selected operation lost its cross: %+v", e)
	}
}
