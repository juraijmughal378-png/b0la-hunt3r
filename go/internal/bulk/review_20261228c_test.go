package bulk

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AQ third pass (2026-12-28): batchSize read the
// body through a last-wins JSON parse, so a duplicate
// ids key whose first occurrence carried the batch
// measured as the small last occurrence. Parsers
// disagree on first vs last duplicate keys — apicost
// and amplify judge duplicates worst-first — so the
// largest ids occurrence is the recorded batch size.
func TestReview20261228cDuplicateIDsKeyWorstFirst(t *testing.T) {
	ops := Analyze(reviewSpec(t), []models.Exchange{
		ex("alice", "POST", "http://lab/api/docs/batch", 200,
			`{"document_ids":[1,2,3,4,5],"document_ids":[6]}`),
	})
	if len(ops) != 1 || ops[0].MaxBatch != 5 {
		t.Fatalf("duplicate ids key ops=%+v, want MaxBatch 5", ops)
	}
	// Positive controls: last occurrence largest still
	// measures largest, and an ordinary body is unchanged.
	ops = Analyze(reviewSpec(t), []models.Exchange{
		ex("alice", "POST", "http://lab/api/docs/batch", 200,
			`{"document_ids":[6],"document_ids":[1,2,3]}`),
		ex("alice", "POST", "http://lab/api/docs/batch", 200,
			`{"document_ids":[1,2]}`),
	})
	if len(ops) != 1 || ops[0].MaxBatch != 3 {
		t.Fatalf("control ops=%+v, want MaxBatch 3", ops)
	}
	// Lookalike control: a duplicate non-ids array does
	// not inflate the batch.
	if got := batchSize(`{"tags":[1,2,3,4,5],"tags":[6],"document_ids":[1,2]}`); got != 2 {
		t.Fatalf("batchSize duplicate tags = %d, want 2", got)
	}
}
