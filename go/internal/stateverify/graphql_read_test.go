package stateverify

import "testing"

func TestIsGraphQLQueryBodyAccepts(t *testing.T) {
	for _, body := range []string{
		`{"query":"query($id: ID!) { node(id: $id) { id body } }","variables":{"id":"x"}}`,
		`{"query":"{ viewer { id } }"}`,
		`{"query":"query GetDoc { document { id } } fragment F on Document { id }","operationName":"GetDoc"}`,
		`{"query":"query { search(text: \"mutation subscription\") { id } }"}`,
		`{"query":"# mutation in a comment\nquery { node { id } }"}`,
		`{"query":"query { node { ...F } } fragment F on Document { body }"}`,
	} {
		if !isGraphQLQueryBody(body) {
			t.Errorf("refused valid query: %s", body)
		}
	}
}

func TestIsGraphQLQueryBodyRefuses(t *testing.T) {
	for _, body := range []string{
		``,
		`{"query":"mutation { deleteDocument(id: 1) { id } }"}`,
		`{"query":"subscription { docChanged { id } }"}`,
		`{"query":"query A { node { id } } mutation B { deleteDocument { id } }","operationName":"A"}`,
		`{"query":"query A { node { id } } query B { node { id } }"}`,
		`{"query":"query A { node { id } }","operationName":"B"}`,
		`[{"query":"query { node { id } }"}]`,
		`{"query":""}`,
		`{"variables":{}}`,
		`not json`,
		`{"query":"query { node { id } "}`,
		`{"query":"query { node { id } }} trailing"}`,
	} {
		if isGraphQLQueryBody(body) {
			t.Errorf("accepted dangerous body: %s", body)
		}
	}
}

func FuzzIsGraphQLQueryBodyNeverAcceptsMutation(f *testing.F) {
	f.Add(`{"query":"query { node { id } }"}`)
	f.Add(`{"query":"mutation { deleteDocument { id } }"}`)
	f.Add(`{"query":"query { a } mutation { b }"}`)
	f.Fuzz(func(t *testing.T, body string) {
		if isGraphQLQueryBody(body) {
			// Accepted bodies must not carry a bare
			// mutation/subscription definition keyword
			// outside literals.
			doc := stripGraphQLLiterals(body)
			for _, kw := range []string{"mutation", "subscription"} {
				if containsWord(doc, kw) {
					t.Fatalf("accepted body with %s: %q", kw, body)
				}
			}
		}
	})
}

func containsWord(s, w string) bool {
	for i := 0; i+len(w) <= len(s); i++ {
		if s[i:i+len(w)] == w {
			before := i == 0 || !isGraphQLNameChar(s[i-1])
			after := i+len(w) == len(s) || !isGraphQLNameChar(s[i+len(w)])
			if before && after {
				return true
			}
		}
	}
	return false
}
