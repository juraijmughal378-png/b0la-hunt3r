package websocket

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardeningOnly(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

// Identity labels must be normalised: whitespace variants
// of one identity are one identity (no fabricated
// cross-identity serve), and an empty label is not an
// identity.
func TestHardeningIdentityNormalisation(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex(" alice ", "GET", "wss://chat.example.test/ws", 101),
		ex("alice", "GET", "wss://chat.example.test/ws", 101),
		ex("", "GET", "wss://chat.example.test/ws", 403),
	}))
	if e.Verdict != VerdictServed {
		t.Fatalf("verdict = %s, want served (one identity): %+v", e.Verdict, e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) ||
		!reflect.DeepEqual(e.ServedTo, []string{"alice"}) {
		t.Fatalf("identities = %v servedTo = %v", e.Identities, e.ServedTo)
	}
}

// Method spelling: surrounding whitespace must not hide a
// socket-path GET.
func TestHardeningMethodWhitespace(t *testing.T) {
	for _, method := range []string{" get ", "\tGET", "Get"} {
		entries := Analyze([]models.Exchange{
			ex("alice", method, "https://chat.example.test/ws", 200),
		})
		if len(entries) != 1 {
			t.Fatalf("method %q: entries = %+v", method, entries)
		}
	}
}

// Host spellings of one endpoint (default port, trailing
// dot) must group into one entry, so a cross-identity
// serve is not split away.
func TestHardeningHostSpellingGrouping(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://chat.example.test/ws", 101),
		ex("bob", "GET", "wss://chat.example.test:443/ws", 101),
		ex("carol", "GET", "wss://chat.example.test./ws", 403),
	}))
	if e.Endpoint != "wss://chat.example.test/ws" || e.Hits != 3 {
		t.Fatalf("entry = %+v", e)
	}
	if e.Verdict != VerdictCrossIdentityServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	// Same for ws default port.
	e = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "ws://chat.example.test/ws", 101),
		ex("alice", "GET", "ws://chat.example.test:80/ws", 101),
	}))
	if e.Hits != 2 || e.Endpoint != "ws://chat.example.test/ws" {
		t.Fatalf("ws entry = %+v", e)
	}
}

// Short/opaque identifier segments and ObjectIds must fold
// to {id}, never print verbatim in the endpoint template.
func TestHardeningTemplateFoldsShortIDs(t *testing.T) {
	for _, seg := range []string{
		"abc123", "cust_42", "-123", "42.json", "u12345",
		"507f1f77bcf86cd799439011",
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "wss://chat.example.test/ws/"+seg, 101),
		}))
		if strings.Contains(e.Endpoint, seg) {
			t.Fatalf("segment %q leaked verbatim: %s", seg, e.Endpoint)
		}
		if e.Endpoint != "wss://chat.example.test/ws/{id}" {
			t.Fatalf("segment %q endpoint = %s", seg, e.Endpoint)
		}
	}
}

// Matrix parameters (;jsessionid=…) are session material
// and must never survive into the template.
func TestHardeningMatrixParamNotLeaked(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://chat.example.test/ws;jsessionid=zzz999secret", 101),
	}))
	if strings.Contains(e.Endpoint, "zzz999secret") || strings.Contains(e.Endpoint, "jsessionid") {
		t.Fatalf("endpoint leaks matrix parameter: %s", e.Endpoint)
	}
}

// Case, dot-segment and percent-encoded spellings of one
// socket path must group together.
func TestHardeningPathSpellingGrouping(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://chat.example.test/ws", 101),
		ex("bob", "GET", "wss://chat.example.test/WS", 101),
		ex("carol", "GET", "wss://chat.example.test/api/../ws", 403),
		ex("dave", "GET", "wss://chat.example.test/./ws", 403),
		ex("erin", "GET", "wss://chat.example.test/%77s", 403),
	}))
	if e.Hits != 5 || e.Verdict != VerdictCrossIdentityServed {
		t.Fatalf("entry = %+v", e)
	}
}

// An https 101 upgrade and a wss URL for the same host/path
// are the same socket endpoint; splitting them hides the
// cross-identity serve.
func TestHardeningHTTPSUpgradeGroupsWithWSS(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://chat.example.test/ws", 101),
		ex("bob", "GET", "wss://chat.example.test/ws", 101),
	}))
	if e.Hits != 2 || e.Verdict != VerdictCrossIdentityServed {
		t.Fatalf("entry = %+v", e)
	}
}

// Credential parameter variants a browser client would
// actually use must flag; an empty value carries no
// credential and must not.
func TestHardeningTokenParamVariantsAndEmpty(t *testing.T) {
	for _, name := range []string{
		"x-api-key", "bearer_token", "ticket", "sig", "signature",
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "wss://chat.example.test/ws?"+name+"=s3cr3t-value", 101),
		}))
		if e.Verdict != VerdictTokenInURL {
			t.Fatalf("param %s verdict = %s", name, e.Verdict)
		}
		if strings.Contains(e.Detail(), "s3cr3t-value") {
			t.Fatalf("param %s detail leaks value: %s", name, e.Detail())
		}
	}
	for _, rawURL := range []string{
		"wss://chat.example.test/ws?token=",
		"wss://chat.example.test/ws?token",
		"wss://chat.example.test/ws?token=%20",
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", rawURL, 101),
		}))
		if e.Verdict == VerdictTokenInURL || len(e.TokenParams) != 0 {
			t.Fatalf("%s flagged token with no value: %+v", rawURL, e)
		}
	}
}

// Semicolon is accepted as a query separator by several
// servers; a token behind it must still flag.
func TestHardeningSemicolonQuerySeparator(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://chat.example.test/ws?room=general;token=s3cr3t-value", 101),
	}))
	if e.Verdict != VerdictTokenInURL {
		t.Fatalf("verdict = %s entry = %+v", e.Verdict, e)
	}
}

// Token parameter name spellings must not split the
// recorded name set into duplicates of one parameter.
func TestHardeningTokenParamNameDedup(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://chat.example.test/ws?token=aaa", 101),
		ex("alice", "GET", "wss://chat.example.test/ws?Token=bbb", 101),
		ex("alice", "GET", "wss://chat.example.test/ws?TOKEN=ccc", 101),
	}))
	if len(e.TokenParams) != 1 {
		t.Fatalf("token params = %v, want one canonical name", e.TokenParams)
	}
}

// inet_aton loopback spellings are loopback: plaintext ws
// to them must not flag as plaintext_ws.
func TestHardeningLoopbackSpellings(t *testing.T) {
	for _, rawURL := range []string{
		"ws://127.1/ws",
		"ws://0177.0.0.1/ws",
		"ws://2130706433/ws",
		"ws://0x7f000001/ws",
		"ws://[0:0:0:0:0:0:0:1]/ws",
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", rawURL, 101),
		}))
		if e.Verdict == VerdictPlaintextWS {
			t.Fatalf("%s flagged plaintext: %+v", rawURL, e)
		}
	}
}

// A captured Sec-WebSocket-Key request header proves a
// handshake attempt even on a non-socket path answered
// 200 (polling fallback); header name case/whitespace
// variants count.
func TestHardeningUpgradeHeaderDetection(t *testing.T) {
	for _, name := range []string{"Sec-WebSocket-Key", "sec-websocket-key", " sec-websocket-key "} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://chat.example.test/realtime", Status: 200,
			RequestHeaders: []models.HeaderRecord{{Name: name, Present: true}},
		}})
		if len(entries) != 1 {
			t.Fatalf("header %q: entries = %+v", name, entries)
		}
	}
	// transport=websocket is the Socket.IO spelling of the
	// same thing on a non-socket path.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://chat.example.test/realtime?EIO=4&transport=websocket", 200),
	})
	if len(entries) != 1 {
		t.Fatalf("transport=websocket entries = %+v", entries)
	}
}

// An unknown verdict must not be described as the
// inconclusive shape.
func TestHardeningUnknownVerdictDetail(t *testing.T) {
	e := Entry{Endpoint: "wss://chat.example.test/ws", Verdict: "bogus", Statuses: []int{101}}
	if strings.Contains(e.Detail(), "cannot be judged") {
		t.Fatalf("unknown verdict misreported: %s", e.Detail())
	}
}

// Invariants: status boundaries, cross-host separation,
// determinism, input immutability, slice independence.
func TestHardeningBoundariesDeterminismImmutability(t *testing.T) {
	// Only 101/200 are serves.
	for _, status := range []int{100, 102, 201, 204, 301} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "wss://chat.example.test/ws", status),
			ex("bob", "GET", "wss://chat.example.test/ws", status),
		}))
		if len(e.ServedTo) != 0 || e.Verdict == VerdictCrossIdentityServed {
			t.Fatalf("status %d counted as serve: %+v", status, e)
		}
	}
	// Same path on two hosts stays two entries.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "wss://a.example.test/ws", 101),
		ex("bob", "GET", "wss://b.example.test/ws", 101),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-host merged: %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictServed {
			t.Fatalf("cross-host verdict = %s", e.Verdict)
		}
	}
	// Determinism + immutability.
	input := []models.Exchange{
		ex("bob", "GET", "wss://chat.example.test/ws/42?token=aaa", 101),
		ex("alice", "GET", "ws://chat.example.test/ws", 403),
		ex("alice", "GET", "wss://chat.example.test/ws/7", 200),
	}
	snapshot := append([]models.Exchange{}, input...)
	first := Analyze(input)
	for i := 0; i < 20; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs: %+v vs %+v", i, got, first)
		}
	}
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatalf("input mutated: %+v", input)
	}
	if len(first) > 0 && len(first[0].Identities) > 0 {
		first[0].Identities[0] = "mutated"
		if again := Analyze(input); again[0].Identities[0] == "mutated" {
			t.Fatal("returned slices alias internal state")
		}
	}
}
