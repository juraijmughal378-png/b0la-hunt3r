package bulk

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass (encoded JSON): a recorded batch
// whose ids array rides inside a string-encoded JSON
// payload ({"data":"{\"ids\":[…]}"}) measured zero — the
// double-encoded body is the same batch the plain spelling
// already counts.
func TestBulk20261229cStringEncodedIDsArray(t *testing.T) {
	ids := make([]int, 0, 4)
	for i := 1; i <= 4; i++ {
		ids = append(ids, 1000+i)
	}
	inner, _ := json.Marshal(map[string][]int{"ids": ids})
	body, _ := json.Marshal(map[string]string{"data": string(inner)})
	ops := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "POST", "https://api.example.test/api/documents/batch", 200, string(body)),
	})
	found := false
	for _, op := range ops {
		if op.MaxBatch == 4 {
			found = true
		}
	}
	if !found {
		t.Fatalf("ops=%+v, want an operation with MaxBatch 4 from the encoded ids array", ops)
	}
	// Positive control: the plain ids spelling still counts.
	plain := fmt.Sprintf(`{"ids":[%d,%d,%d,%d]}`, ids[0], ids[1], ids[2], ids[3])
	ops = Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "POST", "https://api.example.test/api/documents/batch", 200, plain),
	})
	found = false
	for _, op := range ops {
		if op.MaxBatch == 4 {
			found = true
		}
	}
	if !found {
		t.Fatalf("plain control ops=%+v, want MaxBatch 4", ops)
	}
	// Benign control: an encoded non-ids array is not a batch.
	benignInner, _ := json.Marshal(map[string][]string{"tags": {"a", "b", "c", "d"}})
	benign, _ := json.Marshal(map[string]string{"data": string(benignInner)})
	ops = Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "POST", "https://api.example.test/api/documents/batch", 200, string(benign)),
	})
	for _, op := range ops {
		if op.MaxBatch != 0 {
			t.Errorf("encoded tags counted as batch: %+v", ops)
		}
	}
}
