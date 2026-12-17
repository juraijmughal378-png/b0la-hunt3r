package webrtcguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 8 (2026-12-16): adversarial FP/TP/boundary/
// unicode/huge shapes, confirmed failing first where noted.
// (Wave 61 supersedes the earlier string-quoted-code pin:
// only executable code counts, so code quoted inside a
// string literal or HTML prose is inert like comments.)

// RTCPeerConnection is a constructor on the global object:
// bare calls, member lookalikes and $-prefixed names are other
// code, while global-object and legacy-prefixed spellings run.
func TestHardeningPeerConnectionSpellings(t *testing.T) {
	for _, body := range []string{
		`RTCPeerConnection()`,
		`new foo.RTCPeerConnection()`,
		`new $RTCPeerConnection()`,
		`new RTCPeerConnection2()`,
		`// new RTCPeerConnection()`,
		`/* new RTCPeerConnection() */`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/call", body),
		})
		if len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`new window.RTCPeerConnection()`,
		`new self.RTCPeerConnection()`,
		`new globalThis["RTCPeerConnection"]()`,
		"new\u00a0RTCPeerConnection()",
		`new /*gate*/ RTCPeerConnection()`,
		`new RTCPeer\u0043onnection()`,
		`new webkitRTCPeerConnection()`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/call", body),
		})
		if _, ok := verdicts(entries)[VerdictPeerConnection]; !ok {
			t.Errorf("body %q entries = %+v, want peer-connection", body, entries)
		}
	}
}

// An ICE entry is a quoted URL with a host shape; prose that
// happens to contain turn:/stun: is not a server. IPv6 hosts
// and a trailing-dot same host are judged canonically.
func TestHardeningICEShapes(t *testing.T) {
	for _, body := range []string{
		`<p>turn:over a new leaf, stun:gun for hire</p>`,
		`const note = "turn:over a new leaf";`,
		`const note = "stun:gun";`,
		`<p>urls: turn:turn.example.test:3478 in the docs</p>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/call", body),
		})
		if len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/call",
			`const cfg = {iceServers:[{urls:"stun:app.example.test.:3478"},`+
				`{urls:"stun:[::1]:3478"}]};`),
	})
	e, ok := verdicts(entries)[VerdictSTUNServer]
	if !ok || e.Hits != 2 {
		t.Fatalf("entries = %+v, want 2 stun", entries)
	}
	want := "stun:cross-origin,stun:same-origin"
	if strings.Join(e.Shapes, ",") != want {
		t.Fatalf("shapes = %v, want %s", e.Shapes, want)
	}
	entries = Analyze([]models.Exchange{
		page("https://[::1]/call",
			`const cfg = {iceServers:[{urls:"stun:[0:0:0:0:0:0:0:1]:3478"}]};`),
	})
	e, ok = verdicts(entries)[VerdictSTUNServer]
	if !ok || len(e.Shapes) != 1 || e.Shapes[0] != "stun:same-origin" {
		t.Fatalf("ipv6 entries = %+v, want same-origin stun", entries)
	}
}

// A TURN credential is a non-empty credential field in the
// same object as the urls entry (last duplicate wins), not a
// fetch-style credentials mode, an empty value, or a field in
// a neighbouring object however close it sits.
func TestHardeningCredentialObjectScoping(t *testing.T) {
	for _, body := range []string{
		`const a = {urls:"turn:turn.example.test"}; const b = {credential:"example"};`,
		`const cfg = {iceServers:[{urls:"turn:turn.example.test", credentials:"include"}]};`,
		// The RTCIceServer member is exactly "credential";
		// plural/capitalised keys are ignored by browsers.
		`const cfg = {iceServers:[{urls:"turn:turn.example.test", credentials:"example"}]};`,
		`const cfg = {iceServers:[{urls:"turn:turn.example.test", Credentials:"example"}]};`,
		`const cfg = {iceServers:[{urls:"turn:turn.example.test", credential:""}]};`,
		`const cfg = {iceServers:[{urls:"turn:turn.example.test", credential:"example", credential:""}]};`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/call", body),
		})
		if _, ok := verdicts(entries)[VerdictTURNCredentials]; ok {
			t.Errorf("body %q entries = %+v, want no loud", body, entries)
		}
		if _, ok := verdicts(entries)[VerdictTURNServer]; !ok {
			t.Errorf("body %q entries = %+v, want quiet turn", body, entries)
		}
	}
	long := `const cfg = {iceServers:[{urls:["turn:turn.example.test",` +
		strings.Repeat(`"stun:stun.example.test",`, 30) +
		`"turn:turn2.example.test"], username:"example", credential:"example"}]};`
	for _, body := range []string{
		long,
		`const cfg = {iceServers:[{urls:"turn:turn.example.test", "credential":"example"}]};`,
		`const cfg = {iceServers:[{urls:"turn:turn.example.test", credential:"", credential:"example"}]};`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/call", body),
		})
		if _, ok := verdicts(entries)[VerdictTURNCredentials]; !ok {
			t.Errorf("body %.60q entries = %+v, want loud", body, entries)
		}
	}
}

// Signalling hints match whole host/path/identifier segments:
// heartc, peerless, socketry and signalement are ordinary
// words, while the real segment spellings still flag. Literal
// escapes and literal concatenation are the value a browser
// uses.
func TestHardeningSignalingSegmentsAndLiterals(t *testing.T) {
	for _, body := range []string{
		`const a = "http://heartc.example.test/join";`,
		`const a = "http://peerless.example.test/join";`,
		`const a = "http://app.example.test/socketry";`,
		`const signalement = "http://app.example.test/join";`,
		`const unsignaled = "http://app.example.test/join";`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/call", body),
		})
		if len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`const signalingEndpoint = "http://app.example.test/join";`,
		`const a = "ws://app.example.test/websocket";`,
		`const a = "http://app.example.test/peer-connection";`,
		`const a = "\x68ttp://signal.example.test/rtc";`,
		`const a = "http:\/\/signal.example.test/rtc";`,
		`const a = "http://" + "signal.example.test/rtc";`,
		`const a = "http://signal.example.test/" + path;`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/call", body),
		})
		if _, ok := verdicts(entries)[VerdictCleartextSignaling]; !ok {
			t.Errorf("body %q entries = %+v, want cleartext loud", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/call",
			`const a = "http://app.example.test" + path;`),
	})
	if len(entries) != 0 {
		t.Fatalf("glued-dynamic entries = %+v, want none", entries)
	}
}

// Huge input stays bounded: many prose turn: mentions and a
// long credential-free object invent nothing.
func TestHardeningHugeInput(t *testing.T) {
	// Wave 61: the config must be in a script element to
	// run; bare JS after HTML prose is inert text.
	body := strings.Repeat(`<p>turn:over stun:gun</p>`, 4000) +
		`<script>const cfg = {iceServers:[{urls:"turn:turn.example.test"}]};</script>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/call", body),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictTURNServer {
		t.Fatalf("entries = %+v, want one quiet turn", entries)
	}
}

// Direct edges of segment splitting and ICE host shapes.
func TestHardeningSegmentEdges(t *testing.T) {
	for ident, want := range map[string]string{
		"signalingEndpoint": "signaling,endpoint",
		"websocket_url":     "websocket,url",
		"signalement":       "signalement",
	} {
		if got := strings.Join(camelSegments(ident), ","); got != want {
			t.Errorf("camelSegments(%q) = %q, want %q", ident, got, want)
		}
	}
	for _, tc := range []struct {
		host, port string
		want       bool
	}{
		{"relay", "3478", true}, {"relay", "", false},
		{"turn.example.test", "", true},
		{"turn..example.test", "", false},
		{"[::1]", "", true},
	} {
		if got := validICEHost(tc.host, tc.port); got != tc.want {
			t.Errorf("validICEHost(%q,%q) = %v, want %v",
				tc.host, tc.port, got, tc.want)
		}
	}
}

// Direct edges of the shared JS view / host canonicalisation.
func TestHardeningJSViewEdges(t *testing.T) {
	if got := codeView(`const r = /x\/y/; a();`); strings.Contains(got, `x\/y`) {
		t.Fatalf("regex literal not blanked: %q", got)
	}
	if got := codeView(`a / b; c();`); !strings.Contains(got, "c()") {
		t.Fatalf("division hid code: %q", got)
	}
	if got := codeView("a\u2003b"); got != "a b" {
		t.Fatalf("unicode whitespace = %q", got)
	}
	if got := codeView(`<!-- x() --> y();`); strings.Contains(got, "x()") {
		t.Fatalf("html comment not blanked: %q", got)
	}
	for host, want := range map[string]string{
		"0177.0.0.1": "127.0.0.1", "127.1": "127.0.0.1",
		"256.0.0.1": "256.0.0.1", "APP.example.test.": "app.example.test",
	} {
		if got := canonicalHost(host); got != want {
			t.Errorf("canonicalHost(%q) = %q, want %q", host, got, want)
		}
	}
	if !isLoopbackCanonical("127.0.0.2") ||
		isLoopbackCanonical("127.0.0.1.evil.example.test") ||
		!isLoopbackCanonical("dev.localhost.") {
		t.Fatalf("isLoopbackCanonical edge mismatch")
	}
}
