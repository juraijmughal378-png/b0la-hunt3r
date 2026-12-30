package websocket

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-30 lane AF: a credential glued into a
// compound parameter NAME (<secret>_token) was recorded
// whole in TokenParams — normalisation strips the
// separators secret-shape checks key on, so the entry
// itself carried the secret even though Detail redacted
// it. The verdict must stay, the name must collapse to
// the credential suffix it matched. Canary assembled at
// runtime.
func TestReview20261230SecretInParamName(t *testing.T) {
	canary := "canaryaf30" + strings.Repeat("x9", 12)
	for _, raw := range []string{
		"wss://h.example.test/ws?" + canary + "_token=1",
		"wss://h.example.test/ws#" + canary + "_secret=1",
		"wss://h.example.test/ws;" + canary + "_password=1",
		"wss://h.example.test/ws/" + canary + "_token/value123",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", raw, 101)}))
		if e.Verdict != VerdictTokenInURL {
			t.Fatalf("%q verdict = %s, want token_in_url", raw, e.Verdict)
		}
		joined := strings.Join(e.TokenParams, ",") + e.Endpoint + e.Detail()
		if strings.Contains(joined, canary) {
			t.Fatalf("secret in param name leaked: %+v detail=%q", e, e.Detail())
		}
		if len(e.TokenParams) != 1 {
			t.Fatalf("token params = %v, want one collapsed name", e.TokenParams)
		}
	}
	// Positive control: an ordinary compound name is
	// still recorded whole.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://h.example.test/ws?reset_token=abc", 101),
	}))
	if e.Verdict != VerdictTokenInURL ||
		!reflect.DeepEqual(e.TokenParams, []string{"resettoken"}) {
		t.Fatalf("positive control: %+v", e)
	}
}
