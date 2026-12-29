package recovery

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Third pass, vocabulary: lost-password routes and the
// recovery_code / reset_key / magic_link token names were
// unknown, so those recovery endpoints and URL tokens
// inventoried nothing.
func TestReview29cLostPasswordAndCodeNames(t *testing.T) {
	fake := strings.Join([]string{"fake", "value", "29"}, "-")
	for _, u := range []string{
		"https://app.example/lost-password?recovery_code=" + fake,
		"https://app.example/forgotten-password?reset_key=" + fake,
		"https://app.example/reset?magic_link=" + fake,
	} {
		out := Analyze([]models.Exchange{
			ex("alice", "GET", u, 200, ""),
		})
		if len(out) != 1 || out[0].Verdict != VerdictResetTokenInURL {
			t.Errorf("%s: %+v, want token-in-url", u, out)
		}
		for _, e := range out {
			if strings.Contains(e.Endpoint+e.Detail(), fake) {
				t.Errorf("value leaked: %+v", e)
			}
		}
	}
	// Controls: ordinary route and known spelling unchanged.
	if out := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example/notes?view=full", 200, ""),
	}); len(out) != 0 {
		t.Errorf("notes invented: %+v", out)
	}
	out := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example/reset?token="+fake, 200, ""),
	})
	if len(out) != 1 || out[0].Verdict != VerdictResetTokenInURL {
		t.Errorf("token control: %+v", out)
	}
}
