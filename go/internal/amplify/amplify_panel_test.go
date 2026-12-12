package amplify

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Panel review 2026-12-12: large pure-query batches are
// quiet; a mutation or sensitive field makes them loud.
func TestLargeBatchDangerousShapes(t *testing.T) {
	// Sensitive aliased field inside a large batch.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(12, "{ a: verifyOtp(code: \"1\") { ok } }")),
	})
	if !verdicts(entries)[VerdictLargeBatch] {
		t.Fatalf("sensitive field in large batch is loud: %+v", entries)
	}
	// Named mutation and directive-carrying mutation.
	for _, q := range []string{
		"mutation Redeem { redeem { ok } }",
		"mutation($code: String!) { redeem(code: $code) { ok } }",
		"mutation @auth { redeem { ok } }",
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, batchBody(10, q)),
		})
		if !verdicts(entries)[VerdictLargeBatch] {
			t.Fatalf("mutation shape %q is loud: %+v", q, entries)
		}
	}
	// The word inside a string, a comment, or a longer
	// field name is not a mutation operation.
	for _, q := range []string{
		"{ note(text: \"mutation { x }\") { id } }",
		"# mutation { x }\n{ me { id } }",
		"{ mutationCount }",
		"{ mutations { id } }",
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, batchBody(10, q)),
		})
		if verdicts(entries)[VerdictLargeBatch] {
			t.Fatalf("non-mutation %q must stay quiet: %+v", q, entries)
		}
	}
}
