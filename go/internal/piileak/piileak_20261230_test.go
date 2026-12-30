package piileak

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-30 wave4: a JSONP callback wrapper
// (cb({...});) carries the same JSON object as the plain
// body — the client executes the callback and reads the
// fields, so a secret field behind the wrapper is the
// same disclosure. The XSSI guard prefixes were unwrapped
// on 2026-12-29; the callback spelling was not.
func TestPiileak20261230JSONPWrappedJSON(t *testing.T) {
	fake := "fake" + "-pass-" + fmt.Sprintf("%d", 2000+7)
	inner, _ := json.Marshal(map[string]string{"password": fake})
	for _, body := range []string{
		"cb(" + string(inner) + ")",
		"app.cb(" + string(inner) + ");",
		"/**/jQuery3510_123(" + string(inner) + ");",
		`{"data":"cb({\"password\":\"` + fake + `\"})"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/me", 200, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictSecretField ||
			!entries[0].Loud || strings.Contains(entries[0].Detail(), fake) {
			t.Errorf("body %q: entries=%+v, want one loud secret field, value withheld", body, entries)
		}
	}
	// Positive control: the plain object still flags.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/me", 200, string(inner)),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSecretField || !entries[0].Loud {
		t.Errorf("plain control: entries=%+v, want loud secret field", entries)
	}
	// Benign controls: a wrapped benign object, a call
	// whose argument is not JSON, and trailing junk after
	// the wrapper stay quiet.
	benign, _ := json.Marshal(map[string]string{"theme": "dark"})
	for _, body := range []string{
		"cb(" + string(benign) + ");",
		"cb(password)",
		"cb(" + string(inner) + ") trailing()",
		"cb()",
	} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/me", 200, body),
		}); len(got) != 0 {
			t.Errorf("control body %q flagged: %+v", body, got)
		}
	}
}
