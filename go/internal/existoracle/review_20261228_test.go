package existoracle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave I: math-bold method/label spellings
// aggregate with the plain ones (sibling parity), and
// newer provider secret prefixes never print as labels.
func TestReview20261228DisguisedMethodAndLabel(t *testing.T) {
	got := Analyze([]models.Exchange{
		r26Ex("alice", "https://api.example.test/orders/1", 403, "denied"),
		{IdentityLabel: "𝗮𝗹𝗶𝗰𝗲", Method: "𝗚𝗘𝗧",
			URL:    "https://api.example.test/orders/2",
			Status: 404, ResponseBody: "missing"},
	})
	if len(got) != 1 || !got[0].StatusSplit ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Fatalf("disguised method/label split: %+v", got)
	}
	// whsec_/hf_ labels without digits are still secrets.
	for _, label := range []string{
		"whsec_abcdefghijklmnop", "hf_abcdefghijklmnop",
		"dop_v1_abcdefghijklmnop",
	} {
		got = Analyze([]models.Exchange{
			r26Ex(label, "https://api.example.test/orders/1", 403, "denied"),
			r26Ex("alice", "https://api.example.test/orders/2", 404, "missing"),
		})
		blob := strings.Join(got[0].Identities, "|")
		if strings.Contains(blob, "abcdefghijklmnop") {
			t.Fatalf("label %q leaked: %q", label, blob)
		}
	}
	// Positive control: plain split unchanged.
	got = Analyze([]models.Exchange{
		r26Ex("alice", "https://api.example.test/orders/1", 403, "denied"),
		r26Ex("bob", "https://api.example.test/orders/2", 404, "missing"),
	})
	if len(got) != 1 || !got[0].StatusSplit ||
		len(got[0].Identities) != 2 {
		t.Fatalf("plain control broke: %+v", got)
	}
}
