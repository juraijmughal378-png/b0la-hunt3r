package graphql

// Lane BT wave10 2026-12-30 second pass: a GET GraphQL
// envelope separated by semicolons (accepted by
// PHP/Java-style parameter parsers, and already
// accepted in the form-body path) was invisible —
// Go's Query() drops the whole semicolon pair — hiding
// a cross-identity serve and the duplicate-parameter
// differential. Failing-first, positive controls pin
// the &-separated and same-value shapes.

import (
	"net/url"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestLaneBT20261230GETSemicolonEnvelope(t *testing.T) {
	resp := `{"data":{"invoice":{"id":"x"}}}`
	q := `query($id: ID!) { invoice(id: $id) { id } }`
	for name, u := range map[string]string{
		"query first": gqlURL + "?query=" + url.QueryEscape(q) +
			";variables=" + url.QueryEscape(`{"id":"2"}`),
		"variables first": gqlURL + "?variables=" +
			url.QueryEscape(`{"id":"2"}`) + ";query=" + url.QueryEscape(q),
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", u, 200, "", resp),
			ex("bob", "GET", u, 200, "", resp),
		})
		e := hardeningEntry(t, entries, "invoice")
		if e.Verdict != VerdictCrossIDServed || e.CrossIDValues != 1 {
			t.Errorf("%s: %+v, want cross_id_served", name, e)
		}
	}
	// Duplicate query parameter across a semicolon is
	// the same first/last-wins differential as across &.
	u := gqlURL + "?query=" + url.QueryEscape(`{ invoice(id: "2") { id } }`) +
		";query=" + url.QueryEscape(`{ me { id } }`)
	for _, e := range Analyze([]models.Exchange{
		ex("alice", "GET", u, 200, "", resp),
		ex("bob", "GET", u, 200, "", resp),
	}) {
		if e.CrossIDValues != 0 || e.Verdict == VerdictCrossIDServed {
			t.Errorf("semicolon duplicate query judged: %+v", e)
		}
	}
	// Positive control: &-separated GET still crosses.
	u = gqlURL + "?query=" + url.QueryEscape(q) +
		"&variables=" + url.QueryEscape(`{"id":"2"}`)
	e := hardeningEntry(t, Analyze([]models.Exchange{
		ex("alice", "GET", u, 200, "", resp),
		ex("bob", "GET", u, 200, "", resp),
	}), "invoice")
	if e.Verdict != VerdictCrossIDServed {
		t.Errorf("& control lost: %+v", e)
	}
}
