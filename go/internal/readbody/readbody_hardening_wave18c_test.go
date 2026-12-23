package readbody

import "testing"

// Wave 18C (2026-12-22): read-body gate hardening. Every
// unsafe shape below was probed against the pre-fix gate
// and approved; each is a way a supposed read leg could
// carry a write, a second document, or a parser
// differential a server resolves differently from the
// gate. Safe lookalikes pin the false-positive boundary.

func TestWave18CMethodAllowlist(t *testing.T) {
	// A GraphQL query body (or no body) must not bless a
	// write/custom method for a caller trusting this
	// gate alone.
	for _, method := range []string{
		"DELETE", "PUT", "PATCH", "OPTIONS", "TRACE",
		"CONNECT", "PURGE", "delete", " DELETE ",
	} {
		if IsSafeReadBody(method, `{"query":"{ me }"}`) {
			t.Errorf("IsSafeReadBody(%q, GraphQL query) = true, want false", method)
		}
		if IsSafeReadBody(method, "") {
			t.Errorf("IsSafeReadBody(%q, empty) = true, want false", method)
		}
	}
	for _, tc := range []struct{ method, body string }{
		{"", `{"query":"{ me }"}`}, // recorded default = GET
		{"GET", `{"query":"{ me }"}`},
		{"HEAD", ""},
		{"POST", `{"query":"{ me }"}`},
		{"QUERY", `{"filter":{"id":1}}`},
	} {
		if !IsSafeReadBody(tc.method, tc.body) {
			t.Errorf("IsSafeReadBody(%q, %s) = false, want true", tc.method, tc.body)
		}
	}
}

func TestWave18CNestedGraphQLCarrierRefused(t *testing.T) {
	for _, body := range []string{
		// Batch array of envelopes: the top-level
		// GraphQL-shaped refusal never saw these.
		`[{"query":"mutation { deleteNote(id: 1) }"}]`,
		`[{"query":"{ me }"}]`,
		// Nested envelope under a filter key.
		`{"filter":{"query":"mutation { deleteNote(id: 1) }"}}`,
		`{"filter":{"query":"query { me }"}}`,
		`{"filter":{"query":"{ me }"}}`,
		// Envelope parts at any depth.
		`{"filter":{"operationName":"DeleteNote"}}`,
		`{"filter":{"variables":{"id":1}}}`,
		`[{"operationName":"DeleteNote","variables":{}}]`,
	} {
		if IsSafeReadBody("QUERY", body) {
			t.Errorf("IsSafeReadBody(QUERY, %s) = true, want false", body)
		}
	}
	// Search text under a nested query key is an
	// ordinary filter. (A top-level query key already
	// had to pass the GraphQL gate before this wave.)
	for _, body := range []string{
		`{"filter":{"query":"mutation notes"}}`,
		`{"filter":{"query":"notes {draft}"}}`,
		`{"filter":{"query":"delete notes explained"}}`,
	} {
		if !IsSafeReadBody("QUERY", body) {
			t.Errorf("IsSafeReadBody(QUERY, %s) = false, want true", body)
		}
	}
}

func TestWave18CActionCarrierSpellings(t *testing.T) {
	for _, body := range []string{
		// Tokenised carriers: the exact-key set missed
		// every compound spelling.
		`{"actionType":"delete"}`,
		`{"action_type":"delete"}`,
		`{"opType":"remove"}`,
		`{"x":{"operationName":"deleteNote"}}`,
		`{"fn":"deleteNote"}`,
		`{"handler":"delete"}`,
		`{"do":"delete"}`,
		// Separator spellings inside the action value
		// (planlint already split on every separator).
		`{"action":"delete/note"}`,
		`{"action":"delete:note"}`,
		"{\"action\":\"delete\\tnote\"}",
		`{"delete/note":true}`,
		// Encoded spellings a decoding server routes.
		`{"action":"%64elete"}`,
		`{"action":"delete%2Fnote"}`,
		`{"action":"&#100;elete"}`,
		// Unicode spellings a normalising server folds.
		"{\"delete\\u200bNote\":true}",
		"{\"ｄelete\":true}",
		`{"action":"ｄelete"}`,
	} {
		if IsSafeReadBody("QUERY", body) {
			t.Errorf("IsSafeReadBody(QUERY, %s) = true, want false", body)
		}
	}
	// type/kind stay exact-only: a document type named
	// post is a filter, not an action.
	if !IsSafeReadBody("QUERY", `{"documentType":"post","action":"search"}`) {
		t.Error("documentType post filter refused")
	}
}

func TestWave18CWriteVerbSynonymsAndJSONPatch(t *testing.T) {
	for _, body := range []string{
		// JSON Patch (RFC 6902): only remove was caught.
		`[{"op":"add","path":"/title","value":"x"}]`,
		`[{"op":"replace","path":"/title","value":"x"}]`,
		`[{"op":"move","from":"/a","path":"/b"}]`,
		`[{"op":"copy","from":"/a","path":"/b"}]`,
		// Plain write verbs as action values / keys.
		`{"action":"erase"}`,
		`{"action":"drop"}`,
		`{"action":"restore"}`,
		`{"action":"reset"}`,
		`{"action":"execute"}`,
		`{"erase":true}`,
		`{"upsert":{"id":1}}`,
		`{"rename":{"to":"x"}}`,
	} {
		if IsSafeReadBody("QUERY", body) {
			t.Errorf("IsSafeReadBody(QUERY, %s) = true, want false", body)
		}
	}
	// Whole words only: these filter fields merely
	// contain a verb as a substring.
	if !IsSafeReadBody("QUERY", `{"address":"x","editor":"y","copyright":"z","protocol":"https"}`) {
		t.Error("substring lookalike filter fields refused")
	}
}

func TestWave18CPrototypePollutionAndCaseDuplicates(t *testing.T) {
	for _, tc := range []struct{ method, body string }{
		{"QUERY", `{"__proto__":{"isAdmin":true}}`},
		{"QUERY", `{"constructor":{"prototype":{"isAdmin":true}}}`},
		{"QUERY", `{"filter":{"__proto__":{"isAdmin":true}}}`},
		{"POST", `{"query":"{ me }","variables":{"__proto__":{"isAdmin":true}}}`},
		{"POST", `{"query":"{ me }","variables":{"constructor":{"prototype":{"isAdmin":true}}}}`},
		// Case-variant duplicates: one key to a
		// case-insensitive binder, two to a map.
		{"QUERY", `{"Id":1,"id":2}`},
		{"QUERY", `{"filter":{"Owner_ID":1,"owner_id":2}}`},
		{"POST", `{"query":"{ me }","variables":{"id":"1","ID":"2"}}`},
	} {
		if IsSafeReadBody(tc.method, tc.body) {
			t.Errorf("IsSafeReadBody(%s, %s) = true, want false", tc.method, tc.body)
		}
	}
	// Distinct keys differing by more than case, and a
	// protocol variable, stay ordinary.
	if !IsSafeReadBody("QUERY", `{"id":1,"owner_id":2,"protocol":"https"}`) {
		t.Error("distinct filter keys refused")
	}
	if !IsSafeReadBody("POST", `{"query":"{ me }","variables":{"protocol":"https","id":"1"}}`) {
		t.Error("ordinary variables refused")
	}
}

func TestWave18CGraphQLDelimiterMismatch(t *testing.T) {
	// A mismatched closer hid the mutation definition
	// inside what separate brace/paren counters read as
	// a selection set.
	for _, body := range []string{
		`{"query":"query { me(arg: {x: 1) } mutation { deleteNote } }"}`,
		`{"query":"{ me(arg: {x: 1) } mutation { deleteNote } }"}`,
		`{"query":"query { me(arg: [1, 2) }"}`,
		`{"query":"query { me(arg: [1, 2} }"}`,
		`{"query":"query($x: Int = [1, 2) { me }"}`,
	} {
		if IsGraphQLQueryBody(body) {
			t.Errorf("IsGraphQLQueryBody(%s) = true, want false", body)
		}
	}
	// Properly nested object/list argument and variable
	// defaults are ordinary query shape and stay.
	for _, body := range []string{
		`{"query":"query Foo($x: Int = 1, $f: Filter = {tags: [\"a\"], nested: {on: true}}) { me }"}`,
		`{"query":"query { me(arg: [{x: 1}, {y: 2}]) { id } }"}`,
		`{"query":"query { node { ...F } } fragment F on Document { id }"}`,
	} {
		if !IsGraphQLQueryBody(body) {
			t.Errorf("IsGraphQLQueryBody(%s) = false, want true", body)
		}
	}
}
