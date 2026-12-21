package cookieprefix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 23 (extra BJ): ws:// plaintext transport and
// encoded-slash template segments.
func TestWave23WebSocketTransport(t *testing.T) {
	hostOK := models.CookieFlags{Prefix: "host", Secure: true,
		PathPresent: true, PathRoot: true}
	for _, raw := range []string{
		"ws://app.example.test/login",
		`ws:\\app.example.test\login`,
		"ws:app.example.test/login",
		"ws://localhost%09.evil.example/login",
	} {
		entries := Analyze([]models.Exchange{exchange("GET", raw, 200, hostOK)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHostViolation ||
			!strings.Contains(strings.Join(entries[0].Shapes, ","),
				"insecure-transport") {
			t.Fatalf("url %q entries = %+v, want insecure-transport violation", raw, entries)
		}
	}
	for _, raw := range []string{
		"wss://app.example.test/login",
		"ws://localhost/login",
		"ws://127.0.0.1/login",
		"ws://dev.localhost/login",
	} {
		entries := Analyze([]models.Exchange{exchange("GET", raw, 200, hostOK)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHostOK {
			t.Fatalf("url %q entries = %+v, want host-ok", raw, entries)
		}
	}
}

func TestWave23EncodedSlashTemplate(t *testing.T) {
	hostOK := models.CookieFlags{Prefix: "host", Secure: true,
		PathPresent: true, PathRoot: true}
	entries := Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/api%2f..%2flogin", 200, hostOK)})
	if len(entries) != 1 || entries[0].Template != "/api%2F..%2Flogin" {
		t.Fatalf("encoded-slash template = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/token%2fshortsecret/login", 200, hostOK)})
	if len(entries) != 1 || strings.Contains(entries[0].Template, "shortsecret") ||
		strings.Contains(entries[0].Detail(), "shortsecret") {
		t.Fatalf("encoded-slash credential leaked: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/api/%2e%2e/login", 200, hostOK)})
	if len(entries) != 1 || entries[0].Template != "/login" {
		t.Fatalf("encoded dot template = %+v", entries)
	}
}
