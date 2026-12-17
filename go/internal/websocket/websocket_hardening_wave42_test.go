package websocket

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 42: loopback spellings are not plaintext-loud;
// public hosts still are.
func TestWave42LoopbackSpellings(t *testing.T) {
	for _, rawurl := range []string{
		"ws://%6cocalhost:3000/ws",
		"ws://app.localhost.:3000/ws",
		"ws://[::ffff:127.0.0.1]:3000/ws",
		"ws://0177.0.0.1:3000/ws",
		"ws://2130706433:3000/ws",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", rawurl, 101)})
		if len(entries) != 1 || entries[0].Verdict == VerdictPlaintextWS {
			t.Fatalf("url %s entries = %+v", rawurl, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "ws://localhost.evil.test/ws", 101)})
	if len(entries) != 1 || entries[0].Verdict != VerdictPlaintextWS {
		t.Fatalf("lookalike entries = %+v", entries)
	}
}

// Wave 42: token parameter spellings count (names
// only); a malformed pair beside it must not drop it.
func TestWave42TokenParamSpellings(t *testing.T) {
	for _, rawurl := range []string{
		"wss://api.example.test/ws?access%20token=sekrit42",
		"wss://api.example.test/ws?token[]=sekrit42",
		"wss://api.example.test/ws?bad=%zz&token=sekrit42",
		"wss://api.example.test/ws?auth[token]=sekrit42",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", rawurl, 101)})
		if len(entries) != 1 || entries[0].Verdict != VerdictTokenInURL ||
			len(entries[0].TokenParams) == 0 {
			t.Fatalf("url %s entries = %+v", rawurl, entries)
		}
		if strings.Contains(entries[0].Detail(), "sekrit42") ||
			strings.Contains(entries[0].Endpoint, "sekrit42") {
			t.Fatalf("value leak: %+v", entries[0])
		}
	}
	// Empty token value is not a credential in the URL.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "wss://api.example.test/ws?token=", 101)})
	if len(entries) != 1 || entries[0].Verdict == VerdictTokenInURL {
		t.Fatalf("empty token entries = %+v", entries)
	}
}

// Wave 42: socket path spellings — percent-encoded and
// matrix-parameter segments count; assets do not.
func TestWave42SocketPathSpellings(t *testing.T) {
	for _, rawurl := range []string{
		"https://api.example.test/%77s",
		"https://api.example.test/ws;jsessionid=abc",
		"https://api.example.test/WS",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", rawurl, 200)})
		if len(entries) != 1 {
			t.Fatalf("url %s entries = %+v", rawurl, entries)
		}
	}
	for _, rawurl := range []string{
		"https://api.example.test/socket.io/socket.io.js",
		"https://api.example.test/websocket2",
		"https://api.example.test/ws2/feed",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", rawurl, 200)}); len(entries) != 0 {
			t.Fatalf("url %s entries = %+v", rawurl, entries)
		}
	}
}

// Wave 42: identity padding is one identity, never a
// cross-identity serve or a detail-line injection.
func TestWave42PaddingSecrets(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex(" alice ", "GET", "wss://api.example.test/ws?token=sekrit42", 101),
		ex("alice\nFAKE", "GET", "wss://api.example.test/ws", 101),
		ex("alice\u200b", "GET", "wss://api.example.test/ws", 101),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 ||
		entries[0].Identities[0] != "alice" ||
		len(entries[0].ServedTo) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "\n") ||
		strings.Contains(entries[0].Detail(), "sekrit42") {
		t.Fatalf("detail leak: %q", entries[0].Detail())
	}
}

// Wave 42: endpoint spellings group; empty/malformed
// inputs bounded and deterministic.
func TestWave42EndpointGroupingStress(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://%61pi.example.test:443/ws", 101),
		ex("bob", "GET", "wss://api.example.test/ws", 101),
		ex("alice", "GET", "wss://[::1]:443/ws", 101),
		ex("bob", "GET", "wss://[::1]/ws", 101),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictCrossIdentityServed {
			t.Fatalf("entry = %+v", e)
		}
	}
	_ = Analyze(nil)
	_ = Analyze([]models.Exchange{ex("", "", "://bad", 0)})
	again := Analyze([]models.Exchange{
		ex("bob", "GET", "wss://api.example.test/ws", 101),
		ex("alice", "GET", "https://%61pi.example.test:443/ws", 101),
	})
	if len(again) != 1 || again[0].Verdict != VerdictCrossIdentityServed {
		t.Fatalf("again = %+v", again)
	}
}
