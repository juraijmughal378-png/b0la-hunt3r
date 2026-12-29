package piileak

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass (nested wrapper): a JSON object
// serialised inside a string field ({"data":"{\"password\":…}"})
// is the same disclosure as the plain object — double-encoded
// responses are routine (cached/queued payloads, JSON columns
// re-serialised) and the inner field names must be judged.
func TestPiileak20261229bStringEncodedJSONObject(t *testing.T) {
	fake := "fake" + "-pass-" + fmt.Sprintf("%d", 1000+7)
	inner, _ := json.Marshal(map[string]string{"password": fake})
	for _, body := range []string{
		fmt.Sprintf(`{"data":%q}`, string(inner)),
		fmt.Sprintf(`{"data":[%q]}`, string(inner)),
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/me", 200, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictSecretField ||
			!entries[0].Loud || strings.Contains(entries[0].Detail(), fake) {
			t.Errorf("body %s: entries=%+v, want one loud secret field, value withheld", body, entries)
		}
	}
	// Positive control: the plain object still flags.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/me", 200, string(inner)),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSecretField || !entries[0].Loud {
		t.Errorf("plain control: entries=%+v, want loud secret field", entries)
	}
	// Benign controls: an encoded benign object stays quiet,
	// and an encoded masked password is quiet inventory only.
	benign, _ := json.Marshal(map[string]string{"theme": "dark"})
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/me", 200,
			fmt.Sprintf(`{"data":%q}`, string(benign))),
	}); len(got) != 0 {
		t.Errorf("encoded benign object flagged: %+v", got)
	}
	masked, _ := json.Marshal(map[string]string{"password": "********"})
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/me", 200,
			fmt.Sprintf(`{"data":%q}`, string(masked))),
	})
	for _, e := range got {
		if e.Loud {
			t.Errorf("encoded masked password loud: %+v", got)
		}
	}
}
