package readbody

import "testing"

// Review 2026-12-28: a fragment definition on the
// Mutation root refuses, but the inline-fragment spelling
// (... on Mutation) inside a query slipped the gate — the
// same write shape in the other syntax.
func TestReviewInlineFragmentOnMutation(t *testing.T) {
	for _, body := range []string{
		`{"query":"query { ... on Mutation { deleteUser(id: 1) } }"}`,
		`{"query":"query { me { ... on Subscription { changed } } }"}`,
	} {
		if IsSafeReadBody("POST", body) {
			t.Errorf("inline mutation fragment judged safe: %s", body)
		}
	}
	// Positive controls: inline fragments on ordinary types
	// and a fragment spread whose name merely starts with
	// "on" stay safe reads.
	for _, body := range []string{
		`{"query":"query { me { ... on User { name } } }"}`,
		`{"query":"query { me { ...onMutationFields } } fragment onMutationFields on User { name }"}`,
	} {
		if !IsSafeReadBody("POST", body) {
			t.Errorf("ordinary inline fragment refused: %s", body)
		}
	}
}
