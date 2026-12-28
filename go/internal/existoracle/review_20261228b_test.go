package existoracle

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave AN: prefixed-integer IDs (usr_101,
// ord-2026-001) are object IDs; leaving them in the
// template splits 403/404 across templates and hides the
// status split.
func TestReview20261228bPrefixedIDTemplate(t *testing.T) {
	for _, pair := range [][2]string{
		{"https://api.example.test/users/usr_101",
			"https://api.example.test/users/usr_202"},
		{"https://api.example.test/orders/ord-2026-001",
			"https://api.example.test/orders/ord-2026-002"},
	} {
		got := Analyze([]models.Exchange{
			r26Ex("alice", pair[0], 403, "denied"),
			r26Ex("alice", pair[1], 404, "missing"),
		})
		if len(got) != 1 || !got[0].StatusSplit ||
			got[0].Verdict != VerdictStatusSplit {
			t.Fatalf("prefixed IDs %v split templates: %+v", pair, got)
		}
	}
	// Positive controls: plain numeric split unchanged, a
	// version segment is not an ID.
	got := Analyze([]models.Exchange{
		r26Ex("alice", "https://api.example.test/orders/1", 403, "denied"),
		r26Ex("alice", "https://api.example.test/orders/2", 404, "missing"),
	})
	if len(got) != 1 || !got[0].StatusSplit {
		t.Fatalf("numeric control broke: %+v", got)
	}
	if tmpl := EndpointTemplate("GET",
		"https://api.example.test/api/v2/orders/1"); tmpl != "GET /api/v2/orders/{id}" {
		t.Fatalf("version segment folded: %q", tmpl)
	}
}
