package webrtcguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func TestTURNCredentialsLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/call",
			`const pc = new RTCPeerConnection({iceServers:[`+
				`{urls:"turn:turn.example.test:3478", username:"example", credential:"example"}]});`),
	})
	by := verdicts(entries)
	e, ok := by[VerdictTURNCredentials]
	if !ok || !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(e.Shapes) != 1 || e.Shapes[0] != "turn:with-credentials" {
		t.Fatalf("shapes = %v", e.Shapes)
	}
	if e2 := by[VerdictPeerConnection]; e2.Loud || e2.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if !entries[0].Loud {
		t.Fatalf("loud must sort first: %+v", entries)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Detail(), "turn.example.test") {
			t.Fatalf("detail leaks host: %s", entry.Detail())
		}
	}
}

func TestTURNWithoutCredentialsQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/call",
			`const cfg = {iceServers:[{urls:"turns:turn.example.test:5349"}]};`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictTURNServer || e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(e.Shapes) != 1 || e.Shapes[0] != "turns:no-credentials" {
		t.Fatalf("shapes = %v", e.Shapes)
	}
}

func TestSTUNServerQuietCrossAndSameOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/call",
			`const cfg = {iceServers:[{urls:"stun:stun.example.test:19302"},`+
				`{urls:"stun:app.example.test:19302"}]};`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictSTUNServer || e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{"stun:cross-origin", "stun:same-origin"}
	if e.Shapes[0] != want[0] || e.Shapes[1] != want[1] {
		t.Fatalf("shapes = %v", e.Shapes)
	}
}

func TestCleartextSignalingLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/call",
			`const signalingUrl = "http://signal.example.test/rtc";`+
				`const socket = new WebSocket("ws://app.example.test/socket");`+
				`const secure = "wss://signal.example.test/rtc";`+
				`const docs = "http://example.test/help";`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictCleartextSignaling || !e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{"signaling:http-url", "signaling:ws-url"}
	if e.Shapes[0] != want[0] || e.Shapes[1] != want[1] {
		t.Fatalf("shapes = %v", e.Shapes)
	}
	for _, leak := range []string{"signal.example.test", "app.example.test/socket"} {
		if strings.Contains(e.Detail(), leak) {
			t.Fatalf("detail leaks URL %q: %s", leak, e.Detail())
		}
	}
}

func TestPeerConnectionQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/call",
			`const a = new RTCPeerConnection(); const b = new RTCPeerConnection(cfg);`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictPeerConnection ||
		entries[0].Loud || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test/users/42/call"); got != "/users/{id}/call" {
		t.Fatalf("templateOf = %q", got)
	}
}
