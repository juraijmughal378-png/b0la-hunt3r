package webhook

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-8 self-review: the recorded signature field was
// whichever map iteration visited first when a receiver
// payload carried several signature-shaped fields, so the
// entry (and its grouping) was nondeterministic. The
// lexicographically smallest field name must win.
func TestMultipleSignatureFieldsDeterministic(t *testing.T) {
	for i := 0; i < 50; i++ {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/webhooks/receive?token=t&hmac=h&signature=s",
		}})
		found := false
		for _, e := range entries {
			if e.Kind == KindReceiverPayload {
				found = true
				if e.Param != "hmac" {
					t.Fatalf("run %d: signature param %q, want deterministic %q", i, e.Param, "hmac")
				}
			}
		}
		if !found {
			t.Fatal("expected a receiver-payload entry")
		}
	}
}
