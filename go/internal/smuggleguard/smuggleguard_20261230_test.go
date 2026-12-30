package smuggleguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AK wave5 (2026-12-30): the percent-encoded framing
// name labels added 2026-12-29c were not in Detail's
// known-label list, so Detail redacted the module's own
// fixed label as if it were a secret — the report named
// no variant at all. Every label Analyze can generate,
// including stacked percent-encoding layers, must render.
func TestLaneAKPercentEncodedLabelDetail20261230(t *testing.T) {
	for _, name := range []string{
		"transfer%2dencoding",
		"content%2dlength",
		// Stacked encoding layers generate the suffix twice.
		"transfer%252dencoding",
	} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST",
			URL: "https://app.example.test/submit", Status: 200,
			RequestHeaders: []models.HeaderRecord{
				{Name: name, Present: true},
			},
		}})
		if len(es) != 1 || len(es[0].Headers) != 1 {
			t.Fatalf("%s: entries = %+v, want one labelled entry", name, es)
		}
		if !strings.Contains(es[0].Detail(), es[0].Headers[0]) ||
			strings.Contains(es[0].Detail(), "{redacted}") {
			t.Errorf("%s: detail = %s, want label %q rendered",
				name, es[0].Detail(), es[0].Headers[0])
		}
	}
	// Positive control: a hand-built secret-shaped header
	// label still redacts in Detail.
	secret := strings.Join([]string{"gh" + "p", strings.Repeat("a", 20)}, "_")
	d := Entry{Method: "POST", Template: "/submit",
		Verdict: VerdictTEObfuscatedName, Loud: true, Hits: 1,
		Headers: []string{secret}}.Detail()
	if strings.Contains(d, secret) {
		t.Errorf("hand-built secret label leaked: %s", d)
	}
}
