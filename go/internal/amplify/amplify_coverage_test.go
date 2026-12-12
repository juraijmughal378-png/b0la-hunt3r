package amplify

import "testing"

// Coverage hardening (2026-12-12 extra): mutation keyword
// boundary shapes pinned directly.

func TestIsMutationOperationEdges(t *testing.T) {
	cases := map[string]bool{
		"mutation { login }":            true,
		"mutation Login($u: String) {}": true,
		"mutation($u: String) {}":       true,
		"mutation @cached { login }":    true,
		"query { mutationCount }":       false,
		"{ mutations { id } }":          false,
		"mutation":                      false,
		"mutation   ":                   false,
		"mutation! { login }":           false,
		"xmutation { login }":           false,
		"query { viewer { id } }":       false,
		`"mutation { login }"`:          false, // inside a string
	}
	for query, want := range cases {
		if got := isMutationOperation(query); got != want {
			t.Fatalf("isMutationOperation(%q) = %v, want %v", query, got, want)
		}
	}
}
