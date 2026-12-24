package oracle

// Fuzz target for the GraphQL binder (2026-12-24):
// arbitrary bodies must never panic, binding must be
// deterministic, and errors must never echo the body.

import (
	"strings"
	"testing"
)

func FuzzBindGraphQLRequest(f *testing.F) {
	seeds := []string{
		`{"query":"query($id: ID!) { document(id: $id) { id } }","variables":{"id":"1"}}`,
		`{"query":"{ node(id: \"2\") { id } }"}`,
		`[{"query":"{ viewer { id } }"},{"query":"mutation { deleteDocument(id: \"1\") { id } }"}]`,
		`{"query":"query { document(id: \"1\") { ...F } } fragment F on Document { id }"}`,
		`not json`,
		`{"query":123}`,
		`{"query":"{ document(id: $missing) { id } }"}`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		first, err1 := BindGraphQLRequest("https://api.example.test/graphql", body)
		second, err2 := BindGraphQLRequest("https://api.example.test/graphql", body)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("nondeterministic error: %v vs %v", err1, err2)
		}
		if err1 != nil {
			if len(body) >= 16 && strings.Contains(err1.Error(), body) {
				t.Fatalf("error echoes request body")
			}
			return
		}
		if first != second {
			t.Fatalf("nondeterministic binding: %+v vs %+v", first, second)
		}
		if len(first.Hash) != 64 || len(first.TemplateHash) != 64 ||
			len(first.ObjectHash) != 64 {
			t.Fatalf("binding hashes malformed: %+v", first)
		}
	})
}

func BenchmarkBindGraphQLRequest(b *testing.B) {
	body := `{"query":"query($id: ID!) { document(id: $id) { id title body owner } }","variables":{"id":"1"}}`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := BindGraphQLRequest("https://api.example.test/graphql", body); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkConfirmTwiceFunction(b *testing.B) {
	d := Decision{Verdict: Confirmed, Rule: "function_privileged_proof",
		Class: ClassFunctionLevel, OwnerLabel: "admin", AccessedAs: "bob",
		MarkerHash: strings.Repeat("a", 64)}
	run := FunctionBoundRun{Decision: d, Method: "GET",
		FunctionURL:    "https://api.example.test/admin/users",
		ProofValueHash: strings.Repeat("a", 64)}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if out := ConfirmTwiceFunction(run, run); !out.Decision.Reportable {
			b.Fatalf("not reportable: %+v", out.Decision)
		}
	}
}
