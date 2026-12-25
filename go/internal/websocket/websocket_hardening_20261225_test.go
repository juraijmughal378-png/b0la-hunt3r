package websocket

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AG (2026-12-25): double-encoded credential
// parameter names and secret-shaped host labels.

func TestAG25DoubleEncodedTokenParam(t *testing.T) {
	for _, raw := range []string{
		"wss://app.example.test/ws?%2574oken=canarysecretvalue123",
		"wss://app.example.test/ws#%2574oken=canarysecretvalue123",
		"wss://app.example.test/ws;%2574oken=canarysecretvalue123",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", raw, 101)}))
		if e.Verdict != VerdictTokenInURL {
			t.Fatalf("%s: double-encoded token param missed: %+v", raw, e)
		}
		if strings.Contains(e.Endpoint+e.Detail(), "canarysecretvalue123") {
			t.Fatalf("%s: token value leaked: %+v", raw, e)
		}
	}
}

func TestAG25SecretHostLabelRedacted(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://canarysecretvalue123.example.test/ws", 101),
	}))
	if strings.Contains(e.Endpoint+e.Detail(), "canarysecretvalue123") {
		t.Fatalf("secret host label leaked: %+v", e)
	}
}
