package websocket

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave33 second pass: credentials in the authority and
// the compound token names the first pass missed.
func TestWave33UserinfoAndTokenVocabulary(t *testing.T) {
	for _, raw := range []string{
		"wss://user:canaryws33pass@h.example.test/ws",
		"wss://canaryws33user@h.example.test/ws",
		"wss://h.example.test/ws?x-auth-token=canaryws33",
		"wss://h.example.test/ws?jwt_token=canaryws33",
		"wss://h.example.test/ws?secret_key=canaryws33",
		"wss://h.example.test/ws?x-signature=canaryws33",
		"wss://h.example.test/ws?private_token=canaryws33",
		"wss://h.example.test/ws?api_token=canaryws33",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", raw, 101)}))
		if e.Verdict != VerdictTokenInURL || len(e.TokenParams) == 0 {
			t.Fatalf("%q: %+v", raw, e)
		}
		if strings.Contains(e.Endpoint+e.Detail(), "canaryws33") {
			t.Fatalf("%q leaked: %+v %q", raw, e, e.Detail())
		}
	}
}

// Wave33: unspecified/IDNA-dot/zoned loopback spellings
// are not plaintext, and expanded IPv6, invalid ports
// and zone text neither split groups nor print.
func TestWave33LoopbackAndHostCanonicalisation(t *testing.T) {
	for _, raw := range []string{
		"ws://0/ws", "ws://0.0/ws", "ws://localhost../ws",
		"ws://127\u30020\u30020\u30021/ws", "ws://[::1%25lo]/ws",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", raw, 101)}))
		if e.Verdict == VerdictPlaintextWS {
			t.Fatalf("%s flagged plaintext: %+v", raw, e)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "wss://[0:0:0:0:0:0:0:1]/ws", 101),
		ex("bob", "GET", "wss://[::1]/ws", 101),
		ex("alice", "GET", "wss://h.example.test:99999/ws", 101),
		ex("bob", "GET", "wss://h.example.test/ws", 101),
	})
	if len(entries) != 2 {
		t.Fatalf("host spellings split: %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictCrossIdentityServed {
			t.Fatalf("entry %+v", e)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://[fe80::1%25sk-live-canaryws33zone]/ws", 101),
	}))
	if strings.Contains(strings.ToLower(e.Endpoint+e.Detail()), "canaryws33zone") {
		t.Fatalf("IPv6 zone leaked: %+v", e)
	}
}

// Wave33: fullwidth-slash socket paths, comma transport
// lists and underscore header spellings inventory; an
// asset under the mount with matrix params does not.
func TestWave33SocketShapeSpellings(t *testing.T) {
	for _, raw := range []string{
		"https://h.example.test\uff0fws",
		"https://h.example.test/api?transport=websocket,polling",
		"https://h.example.test/api?transport=polling,websocket",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", raw, 200)}); len(entries) != 1 {
			t.Fatalf("%q not inventoried: %+v", raw, entries)
		}
	}
	hdr := ex("alice", "GET", "https://h.example.test/api", 200)
	hdr.RequestHeaders = []models.HeaderRecord{{Name: "Sec_WebSocket_Key", Present: true}}
	if entries := Analyze([]models.Exchange{hdr}); len(entries) != 1 {
		t.Fatalf("underscore header not inventoried: %+v", entries)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.example.test/socket.io/socket.io.js;v=1", 200),
	}); len(entries) != 0 {
		t.Fatalf("asset with matrix params inventoried: %+v", entries)
	}
}

// Wave33: a hand-built detail cannot print a plain
// credential value glued to a sensitive name, and an
// unbounded path segment is never printed whole.
func TestWave33DetailAndSegmentCaps(t *testing.T) {
	e := Entry{
		Endpoint: "wss://h.example.test/ws?token=plaincanaryws33value",
		Verdict:  VerdictServed, Hits: 1, Statuses: []int{101},
		Identities: []string{"alice"}, ServedTo: []string{"alice"},
		TokenParams: []string{strings.Repeat("a", 200)},
	}
	if d := e.Detail(); strings.Contains(d, "plaincanaryws33value") ||
		strings.Contains(d, strings.Repeat("a", 65)) {
		t.Fatalf("detail leaked: %q", d)
	}
	long := strings.Repeat("word-", 40)
	got := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://h.example.test/ws/"+long, 101),
	}))
	if strings.Contains(got.Endpoint, long) {
		t.Fatalf("unbounded segment printed: %+v", got)
	}
}

// Wave33: determinism under reversed input with the new
// spellings in play.
func TestWave33Determinism(t *testing.T) {
	in := []models.Exchange{
		ex("alice", "GET", "wss://user:canaryws33@h.example.test/ws", 101),
		ex("bob", "GET", "wss://[0:0:0:0:0:0:0:1]/ws", 101),
		ex("carol", "GET", "https://h.example.test\uff0fws", 200),
	}
	rev := []models.Exchange{in[2], in[1], in[0]}
	if a, b := Analyze(in), Analyze(rev); !reflect.DeepEqual(a, b) {
		t.Fatalf("nondeterministic:\n%+v\n%+v", a, b)
	}
}
