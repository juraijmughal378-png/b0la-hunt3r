package gqllab

// Adversarial review 2026-12-28: explicit null for a
// nullable argument is "not provided" in GraphQL, not
// a validation error. documentsConnection(first: null)
// and fields(includeDeprecated: null) were refused
// while after: null was already accepted — a valid
// client operation judged as a refusal manufactures a
// defended shape. Failing-first, with positive controls
// that non-null invalid values still refuse and that
// defended scoping still holds.

import (
	"strings"
	"testing"
)

func TestReview20261228NullableArgExplicitNull(t *testing.T) {
	srv, ts := labServer(t, Defended)
	// Literal null first: defaults to a normal page of
	// the caller's own + shared documents, never alice's
	// private marker (bob is the caller in the helper).
	body := labPost20261225(t, ts.URL,
		`query { documentsConnection(first: null) { edges { node { id owner } } } }`, nil)
	if strings.Contains(body, "must be") || !strings.Contains(body, `"owner":"bob"`) {
		t.Errorf("first: null refused or empty: %s", body)
	}
	if strings.Contains(body, srv.AliceMarker) {
		t.Errorf("first: null leaked alice marker in defended mode: %s", body)
	}
	// Variable null first (Relay-style optional variable).
	body = labPost20261225(t, ts.URL,
		`query($first: Int) { documentsConnection(first: $first) { edges { node { owner } } } }`,
		map[string]any{"first": nil})
	if strings.Contains(body, "must be") || !strings.Contains(body, `"owner":"bob"`) {
		t.Errorf("$first null refused or empty: %s", body)
	}
	// includeDeprecated: null behaves as the default.
	body = labPost20261225(t, ts.URL,
		`query { __type(name: "Document") { fields(includeDeprecated: null) { name } } }`, nil)
	if strings.Contains(body, "must be") || !strings.Contains(body, `"name":"body"`) {
		t.Errorf("includeDeprecated: null refused or empty: %s", body)
	}
	body = labPost20261225(t, ts.URL,
		`query($d: Boolean) { __type(name: "Document") { fields(includeDeprecated: $d) { name } } }`,
		map[string]any{"d": nil})
	if strings.Contains(body, "must be") || !strings.Contains(body, `"name":"body"`) {
		t.Errorf("$d null includeDeprecated refused or empty: %s", body)
	}
	// Positive controls: genuinely invalid values still
	// refuse, and a real first: still pages.
	body = labPost20261225(t, ts.URL,
		`query { documentsConnection(first: "10") { edges { node { owner } } } }`, nil)
	if !strings.Contains(body, "first must be") {
		t.Errorf("first: \"10\" not refused: %s", body)
	}
	body = labPost20261225(t, ts.URL,
		`query { documentsConnection(first: 1) { edges { node { owner } } pageInfo { hasNextPage } } }`, nil)
	if !strings.Contains(body, `"hasNextPage":true`) {
		t.Errorf("first: 1 paging lost: %s", body)
	}
	// Required variables still refuse when missing or
	// explicitly null, even in nested positions.
	body = labPost20261225(t, ts.URL,
		`query($d: Boolean!) { __type(name: "Document") { fields(includeDeprecated: $d) { name } } }`, nil)
	if !strings.Contains(body, "missing variable") {
		t.Errorf("missing required $d not refused: %s", body)
	}
	body = labPost20261225(t, ts.URL,
		`query($d: Boolean!) { __type(name: "Document") { fields(includeDeprecated: $d) { name } } }`,
		map[string]any{"d": nil})
	if !strings.Contains(body, "missing variable") {
		t.Errorf("null required $d not refused: %s", body)
	}
	// Omitted optional $first defaults like explicit null.
	body = labPost20261225(t, ts.URL,
		`query($first: Int) { documentsConnection(first: $first) { edges { node { owner } } } }`, nil)
	if strings.Contains(body, "must be") || !strings.Contains(body, `"owner":"bob"`) {
		t.Errorf("omitted optional $first refused or empty: %s", body)
	}
	body = labPost20261225(t, ts.URL,
		`query { __type(name: "Document") { fields(includeDeprecated: "yes") { name } } }`, nil)
	if !strings.Contains(body, "includeDeprecated must be") {
		t.Errorf("includeDeprecated string not refused: %s", body)
	}
}
