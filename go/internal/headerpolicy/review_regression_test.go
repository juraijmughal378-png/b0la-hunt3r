package headerpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-8 self-review: templateOf returned the raw URL on a
// parse error, echoing query/userinfo secrets into the
// entry and detail. An unparseable URL must template to
// "/" like every other module.
func TestUnparseableURLDoesNotLeakRawURL(t *testing.T) {
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		// Control byte makes url.Parse fail.
		URL:             "https://user:canary-secret@api.example.test/page?token=canary-secret\x7f",
		RequestHeaders:  []models.HeaderRecord{{Name: "authorization", Present: true}},
		ResponseHeaders: []models.HeaderRecord{{Name: "cache-control", Present: true, Value: "public"}},
	}})
	if len(entries) == 0 {
		t.Fatal("expected a cache verdict entry")
	}
	for _, e := range entries {
		if strings.Contains(e.Endpoint+e.Detail(), "canary-secret") {
			t.Fatalf("raw URL leaked: %+v", e)
		}
	}
}
