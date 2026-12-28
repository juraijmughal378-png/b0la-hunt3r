package amplify

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave Z (2026-12-28): wave K stopped counting a
// GraphQL response that was errors-only as a whole,
// but a partial batch still pooled every operation:
// operations the server rejected (errors, no data, in
// their batch slot) counted toward sensitive repeats
// and the large-batch size, fabricating the loud shape
// from executions that never happened.
func TestReview20261228bPartialBatchErrorsOnlyOpsNotServed(t *testing.T) {
	data := `{"data":{"a0":false}}`
	errOnly := `{"errors":[{"message":"Cannot query field"}]}`
	resp := func(items ...string) string {
		return "[" + strings.Join(items, ",") + "]"
	}

	// 3 sensitive operations, one rejected: only 2
	// executions were served, below the loud threshold.
	e := ex("alice", "POST", gqlURL, 200, batchBody(3, aliasQuery("verifyOtp", 1)))
	e.ResponseBody = resp(data, data, errOnly)
	entries := Analyze([]models.Exchange{e})
	for _, en := range entries {
		if en.Loud {
			t.Fatalf("2 executed + 1 rejected must not be loud, got %+v", entries)
		}
	}
	// Positive control: 4 operations, one rejected —
	// the 3 executed still flag.
	e = ex("alice", "POST", gqlURL, 200, batchBody(4, aliasQuery("verifyOtp", 1)))
	e.ResponseBody = resp(data, data, data, errOnly)
	entries = Analyze([]models.Exchange{e})
	if en := find(entries, VerdictSensitiveAlias); en == nil || !en.Loud ||
		en.MaxSensitiveRepeats != 3 {
		t.Fatalf("3 executed sensitive ops must still flag: %+v", entries)
	}

	// Large batch pooling: 10 mutation operations, one
	// rejected — 9 served is quiet batch inventory,
	// recorded at its served size.
	e = ex("alice", "POST", gqlURL, 200, batchBody(10, "mutation { doThing }"))
	items := make([]string, 10)
	for i := range items {
		items[i] = `{"data":{"doThing":true}}`
	}
	items[9] = errOnly
	e.ResponseBody = resp(items...)
	entries = Analyze([]models.Exchange{e})
	if en := find(entries, VerdictLargeBatch); en != nil {
		t.Fatalf("9 executed of 10 must not be a large batch: %+v", entries)
	}
	if en := find(entries, VerdictBatchServed); en == nil || en.MaxBatch != 9 {
		t.Fatalf("served batch size must record 9: %+v", entries)
	}
	// Positive control: 11 operations, one rejected —
	// 10 executed is still a large batch.
	e = ex("alice", "POST", gqlURL, 200, batchBody(11, "mutation { doThing }"))
	e.ResponseBody = resp(append(items, `{"data":{"doThing":true}}`)...)
	entries = Analyze([]models.Exchange{e})
	if en := find(entries, VerdictLargeBatch); en == nil || !en.Loud ||
		en.MaxBatch != 10 {
		t.Fatalf("10 executed of 11 must still flag large batch: %+v", entries)
	}
}
