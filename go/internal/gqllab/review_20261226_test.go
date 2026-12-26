package gqllab

// Adversarial review 2026-12-26: lab fidelity holes —
// the HTTP auth scheme is case-insensitive (a lowercase
// "bearer" read as unauthenticated manufactures a
// defended shape), block strings carry GraphQL dedent
// semantics (an indented block-string ID resolved to
// nothing), and identical fields merge under GraphQL
// field-merging rules (refusing them refuses a document
// a real server executes). Positive controls: defended
// mode still refuses every shape, conflicting duplicate
// response keys still refuse whole.

import (
	"strings"
	"testing"
)

func TestReview20261226BearerSchemeCase(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	q := `{"query":` + jsonString(
		`query { node(id: "`+GlobalID("1")+`") { body } }`) + `}`
	for _, auth := range []string{
		"bearer " + bobToken, "BEARER " + bobToken,
		"BeArEr  " + bobToken,
	} {
		_, out := postLab(t, ts, auth, q)
		if !strings.Contains(out, srv.AliceMarker) {
			t.Errorf("auth %q: vulnerable read not served: %s", auth, out)
		}
	}
	// Defended control: same spellings still refused.
	srv2, ts2 := labServer(t, Defended)
	_, out := postLab(t, ts2, "bearer "+bobToken, q)
	if strings.Contains(out, srv2.AliceMarker) ||
		!strings.Contains(out, "FORBIDDEN") {
		t.Errorf("defended lowercase bearer shape: %s", out)
	}
	// Bare token still does not authenticate.
	_, out = postLab(t, ts, bobToken, q)
	if strings.Contains(out, srv.AliceMarker) {
		t.Errorf("bare token authenticated: %s", out)
	}
}

func TestReview20261226BlockStringID(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	for name, query := range map[string]string{
		"indented local": "query { document(id: \"\"\"\n    1\n    \"\"\") { body } }",
		"indented global": "query { node(id: \"\"\"\n    " +
			GlobalID("1") + "\n    \"\"\") { body } }",
		"inline block": `query { document(id: """1""") { body } }`,
	} {
		_, out := postLab(t, ts, bobAuth,
			`{"query":`+jsonString(query)+`}`)
		if !strings.Contains(out, srv.AliceMarker) {
			t.Errorf("%s: block-string ID not resolved: %s", name, out)
		}
	}
	srv2, ts2 := labServer(t, Defended)
	_, out := postLab(t, ts2, bobAuth, `{"query":`+jsonString(
		"query { document(id: \"\"\"\n    1\n    \"\"\") { body } }")+`}`)
	if strings.Contains(out, srv2.AliceMarker) {
		t.Errorf("defended block-string read leaked: %s", out)
	}
}

func TestReview20261226FieldMerging(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	gid := GlobalID("1")
	cases := map[string]string{
		"root merge": `query { node(id: "` + gid + `") { id } ` +
			`node(id: "` + gid + `") { body } }`,
		"nested merge": `query { viewer { documents { id } ` +
			`documents { body } } }`,
		"fragment merge": `query { node(id: "` + gid + `") ` +
			`{ ...A ...B } } fragment A on Document { body } ` +
			`fragment B on Document { body id }`,
		"same scalar twice": `query { node(id: "` + gid +
			`") { body body } }`,
	}
	for name, query := range cases {
		_, out := postLab(t, ts, bobAuth,
			`{"query":`+jsonString(query)+`}`)
		if !strings.Contains(out, srv.AliceMarker) {
			t.Errorf("%s: merged field not served: %s", name, out)
		}
		if strings.Contains(out, "duplicate") {
			t.Errorf("%s: merged field refused as duplicate: %s", name, out)
		}
	}
	// Defended control: merged shapes still refused.
	srv2, ts2 := labServer(t, Defended)
	_, out := postLab(t, ts2, bobAuth, `{"query":`+jsonString(
		`query { node(id: "`+gid+`") { id } node(id: "`+gid+
			`") { body } }`)+`}`)
	if strings.Contains(out, srv2.AliceMarker) {
		t.Errorf("defended merged read leaked: %s", out)
	}
	// Conflicting duplicate keys still refuse whole.
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(
		`query { node(id: "`+gid+`") { x: body x: title } }`)+`}`)
	if strings.Contains(out, srv.AliceMarker) ||
		!strings.Contains(out, "duplicate") {
		t.Errorf("conflicting duplicate key shape: %s", out)
	}
	// Same response key, different arguments: still refused.
	_, out = postLab(t, ts, bobAuth, `{"query":`+jsonString(
		`query { x: node(id: "`+gid+`") { body } x: node(id: "`+
			GlobalID("2")+`") { body } }`)+`}`)
	if strings.Contains(out, srv.AliceMarker) {
		t.Errorf("conflicting-args duplicate executed: %s", out)
	}
}
