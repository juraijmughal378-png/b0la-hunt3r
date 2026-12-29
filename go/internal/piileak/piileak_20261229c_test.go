package piileak

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass (nested wrapper): an XSSI guard
// prefix ()]}', or for(;;);) wraps the same JSON object —
// the client strips it and reads the fields, so a secret
// field behind it is the same disclosure as the plain body.
func TestPiileak20261229cXSSIPrefixedJSON(t *testing.T) {
	fake := "fake" + "-pass-" + fmt.Sprintf("%d", 2000+7)
	inner, _ := json.Marshal(map[string]string{"password": fake})
	for _, prefix := range []string{")]}',\n", "for(;;);"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/me", 200, prefix+string(inner)),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictSecretField ||
			!entries[0].Loud || strings.Contains(entries[0].Detail(), fake) {
			t.Errorf("prefix %q: entries=%+v, want one loud secret field, value withheld", prefix, entries)
		}
	}
	// Positive control: the plain object still flags.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/me", 200, string(inner)),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSecretField || !entries[0].Loud {
		t.Errorf("plain control: entries=%+v, want loud secret field", entries)
	}
	// Benign controls: a prefixed benign object and the
	// prefix alone stay quiet.
	benign, _ := json.Marshal(map[string]string{"theme": "dark"})
	for _, body := range []string{")]}',\n" + string(benign), ")]}',\n"} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/me", 200, body),
		}); len(got) != 0 {
			t.Errorf("control body %q flagged: %+v", body, got)
		}
	}
}
