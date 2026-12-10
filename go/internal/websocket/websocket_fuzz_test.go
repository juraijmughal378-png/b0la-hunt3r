package websocket

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyzeNeverLeaksToken(f *testing.F) {
	f.Add("/ws/chat", 101)
	f.Add("/socket.io", 200)
	f.Fuzz(func(t *testing.T, path string, status int) {
		rawURL := "wss://lab.example.test" + path + "?token=seed-secret-value"
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL, Status: status},
			{IdentityLabel: "bob", Method: "GET", URL: rawURL, Status: status},
		})
		for _, e := range entries {
			if strings.Contains(e.Detail()+e.Endpoint, "seed-secret-value") {
				t.Fatalf("secret leaked: %s %s", e.Endpoint, e.Detail())
			}
		}
	})
}
