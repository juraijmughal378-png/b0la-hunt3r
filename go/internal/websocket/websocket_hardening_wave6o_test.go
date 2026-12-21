package websocket

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave6-O: identity spelling is canonical (case, bidi and
// format padding fold to one identity) and a secret,
// email-shaped or unbounded label is hashed, never
// printed, while distinct labels stay distinct.
func TestWave6OIdentityCanonicalAndRedacted(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("Alice", "GET", "wss://h.example.test/ws", 101),
		ex(" alice\u202e", "GET", "wss://h.example.test/ws", 101),
		ex("ALICE\u200b", "GET", "wss://h.example.test/ws", 101),
	}))
	if e.Verdict != VerdictServed || !reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("case/bidi spellings split: %+v", e)
	}
	entries := Analyze([]models.Exchange{
		ex("sk-live-canaryws6o1", "GET", "wss://h.example.test/ws", 101),
		ex("victim6o@example.test", "GET", "wss://h.example.test/ws", 101),
		ex(strings.Repeat("a", 200), "GET", "wss://h.example.test/ws", 101),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 3 {
		t.Fatalf("redacted labels must stay distinct: %+v", entries)
	}
	joined := strings.Join(entries[0].Identities, " ") + entries[0].Detail()
	for _, canary := range []string{"canaryws6o1", "victim6o", strings.Repeat("a", 65)} {
		if strings.Contains(strings.ToLower(joined), canary) {
			t.Fatalf("identity leak %q in %q", canary, joined)
		}
	}
	for _, id := range entries[0].Identities {
		if !strings.HasPrefix(id, "{redacted}~") {
			t.Fatalf("identity %q not redacted-hash form", id)
		}
	}
}

// Wave6-O: browser URL cleanup — backslash authorities,
// tab-split paths and leading C0 controls judge like the
// URL the client connected to, token included.
func TestWave6OBrowserURLCleanup(t *testing.T) {
	for _, raw := range []string{
		`wss:\\h.example.test\ws?token=canaryws6o2`,
		"wss://h.example.test/w\ts?token=canaryws6o2",
		"\x01\x02 wss://h.example.test/ws?token=canaryws6o2",
		`https://h.example.test\ws`,
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", raw, 101)})
		if len(entries) != 1 {
			t.Fatalf("%q: entries=%+v", raw, entries)
		}
		if strings.Contains(entries[0].Detail(), "canaryws6o2") {
			t.Fatalf("%q: token value leaked: %q", raw, entries[0].Detail())
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", `wss:\\h.example.test\ws?token=canaryws6o2`, 101),
	}))
	if e.Verdict != VerdictTokenInURL || e.Endpoint != "wss://h.example.test/ws" {
		t.Fatalf("backslash spelling: %+v", e)
	}
}

// Wave6-O: lookalike socket segments and token names,
// matrix-parameter tokens, transport[] and a secret host
// label.
func TestWave6OLookalikesMatrixAndHostRedaction(t *testing.T) {
	for _, raw := range []string{
		"https://h.example.test/\uff57\uff53", // fullwidth ws
		"https://h.example.test/w\u0455",      // Cyrillic ѕ
		"https://h.example.test/api?transport[]=websocket",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", raw, 200)}); len(entries) != 1 {
			t.Fatalf("%q not inventoried: %+v", raw, entries)
		}
	}
	for _, raw := range []string{
		"wss://h.example.test/ws?\uff54oken=canaryws6o3",
		"wss://h.example.test/ws;t\u043eken=canaryws6o3",
		"wss://h.example.test/ws;token=canaryws6o3",
		"wss://h.example.test/ws;jsessionid=x;auth=canaryws6o3",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", raw, 101)}))
		if e.Verdict != VerdictTokenInURL || len(e.TokenParams) == 0 {
			t.Fatalf("%q: %+v", raw, e)
		}
		if strings.Contains(e.Endpoint+e.Detail(), "canaryws6o3") {
			t.Fatalf("%q leaked: %+v %q", raw, e, e.Detail())
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://sk-live-canaryws6o4.example.test/ws", 101),
	}))
	if strings.Contains(strings.ToLower(e.Endpoint+e.Detail()), "canaryws6o4") {
		t.Fatalf("secret host label leaked: %+v", e)
	}
}

// Wave6-O: :0443 groups with the portless spelling and
// unspecified connect targets are not plaintext-flagged.
func TestWave6OPortAndUnspecifiedHost(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "wss://h.example.test:0443/ws", 101),
		ex("bob", "GET", "wss://h.example.test/ws", 101),
		ex("alice", "GET", "wss://[::1]:0443/ws", 101),
		ex("bob", "GET", "wss://[::1]/ws", 101),
	})
	if len(entries) != 2 {
		t.Fatalf("port spellings split: %+v", entries)
	}
	for _, entry := range entries {
		if entry.Verdict != VerdictCrossIdentityServed {
			t.Fatalf("entry %+v", entry)
		}
	}
	for _, raw := range []string{"ws://0.0.0.0/ws", "ws://[::]/ws"} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", raw, 101)}))
		if e.Verdict == VerdictPlaintextWS {
			t.Fatalf("%s flagged plaintext: %+v", raw, e)
		}
	}
}

// Wave6-O: a hand-built entry cannot forge a detail line
// or print a secret token.
func TestWave6ODetailScrub(t *testing.T) {
	e := Entry{
		Endpoint: "wss://h.example.test/ws\nFAKE sk-live-canaryws6o5",
		Verdict:  VerdictServed, Hits: 1, Statuses: []int{101},
		Identities: []string{"alice\u202e\nFAKE2"}, ServedTo: []string{"alice"},
	}
	d := e.Detail()
	if strings.ContainsAny(d, "\n\u202e") || strings.Contains(d, "canaryws6o5") {
		t.Fatalf("detail not scrubbed: %q", d)
	}
}

// Wave6-O: determinism under reversed input with the new
// spellings in play.
func TestWave6ODeterminism(t *testing.T) {
	in := []models.Exchange{
		ex("Alice", "GET", `wss:\\h.example.test\ws;token=canaryws6o6`, 101),
		ex("bob", "GET", "wss://h.example.test:0443/ws", 101),
		ex("carol", "GET", "ws://chat.example.test/ws", 403),
	}
	rev := []models.Exchange{in[2], in[1], in[0]}
	if a, b := Analyze(in), Analyze(rev); !reflect.DeepEqual(a, b) {
		t.Fatalf("nondeterministic:\n%+v\n%+v", a, b)
	}
}
