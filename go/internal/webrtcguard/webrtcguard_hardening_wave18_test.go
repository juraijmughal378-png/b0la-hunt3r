package webrtcguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave18 AW: ICE host/port/userinfo shapes,
// credential spread/getter/&& evaluation, signalling
// segment coverage without query/fragment/userinfo false
// positives, scheme-relative cleartext on http pages,
// global-chain destructuring and import/array shadows.

func wave18Entries(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/call", body)})
}

func TestWave18ICEShapes(t *testing.T) {
	quiet := []string{
		`const c={urls:'turn:relay.example.test:99999',credential:'s3cr3tvalue'}`,
		`const c={urls:'turn:relay.example.test:0',credential:'s3cr3tvalue'}`,
		`const c={urls:'turn:relay.example.test:65536',credential:'s3cr3tvalue'}`,
	}
	for _, body := range quiet {
		if got := wave18Entries(body); len(got) != 0 {
			t.Errorf("invalid port flagged %q: %+v", body, got)
		}
	}
	cases := []struct{ body, verdict, shape string }{
		{`const c={urls:'turn:my_relay.example.test',credential:'s3cr3tvalue'}`,
			VerdictTURNCredentials, "turn:with-credentials"},
		{`const c={urls:'turn:%72elay.example.test',credential:'s3cr3tvalue'}`,
			VerdictTURNCredentials, "turn:with-credentials"},
		{`const c={urls:'stun:[fe80::1%25eth0]:3478'}`,
			VerdictSTUNServer, "stun:cross-origin"},
		{`const c={urls:'turn:user@relay.example.test'}`,
			VerdictTURNServer, "turn:no-credentials"},
		{`const c={urls:'turn::s3cr3tvalue@relay.example.test'}`,
			VerdictTURNCredentials, "turn:with-credentials"},
		{`const c={urls:'stun:user:s3cr3tvalue@relay.example.test'}`,
			VerdictSTUNServer, "stun:cross-origin"},
		{`const c={urls:'turn:relay.example.test',...{credential:'s3cr3tvalue'}}`,
			VerdictTURNCredentials, "turn:with-credentials"},
		{`const c={urls:'turn:relay.example.test',get credential(){return 's3cr3tvalue'}}`,
			VerdictTURNCredentials, "turn:with-credentials"},
		{`const c={urls:'turn:relay.example.test',credential:'s3cr3tvalue',...{credential:''}}`,
			VerdictTURNServer, "turn:no-credentials"},
		{`const c={urls:'turn:relay.example.test',credential:'s3cr3tvalue'&&''}`,
			VerdictTURNServer, "turn:no-credentials"},
		{`const c={urls:'turn:relay.example.test',credential:void(0)}`,
			VerdictTURNServer, "turn:no-credentials"},
	}
	for _, c := range cases {
		got := wave18Entries(c.body)
		if len(got) != 1 || got[0].Verdict != c.verdict ||
			len(got[0].Shapes) != 1 || got[0].Shapes[0] != c.shape {
			t.Errorf("%q: %+v want %s %s", c.body, got, c.verdict, c.shape)
		}
		for _, e := range got {
			if strings.Contains(e.Detail(), "s3cr3tvalue") {
				t.Errorf("credential leaked: %s", e.Detail())
			}
		}
	}
}

func TestWave18SignalingShapes(t *testing.T) {
	loud := []string{
		`const u='ws://evil.example.test/ws'`,
		`const u='http://evil.example.test/webrtc'`,
		`const u='http://evil.example.test/signalr'`,
		`const wsUrl='ws://evil.example.test/connect'`,
		`const webrtcUrl='http://evil.example.test/connect'`,
	}
	for _, body := range loud {
		got := wave18Entries(body)
		if len(got) != 1 || got[0].Verdict != VerdictCleartextSignaling ||
			!got[0].Loud {
			t.Errorf("missed signalling %q: %+v", body, got)
		}
	}
	quiet := []string{
		`const u='http://evil.example.test/?next=/signal'`,
		`const u='http://signal@evil.example.test/'`,
		`const u='http://evil.example.test/#signal'`,
		`const u='http://evil.example.test/help?x=websocket'`,
	}
	for _, body := range quiet {
		if got := wave18Entries(body); len(got) != 0 {
			t.Errorf("non-endpoint signalling word flagged %q: %+v", body, got)
		}
	}
	// Scheme-relative inherits the page scheme.
	rel := `const signalingUrl='//evil.example.test/signal'`
	got := Analyze([]models.Exchange{
		page("http://app.example.test/call", rel)})
	if len(got) != 1 || got[0].Verdict != VerdictCleartextSignaling ||
		len(got[0].Shapes) != 1 ||
		got[0].Shapes[0] != "signaling:scheme-relative-url" {
		t.Errorf("scheme-relative on http missed: %+v", got)
	}
	if got := Analyze([]models.Exchange{
		page("https://app.example.test/call", rel)}); len(got) != 0 {
		t.Errorf("scheme-relative on https flagged: %+v", got)
	}
	loop := `const signalingUrl='//127.0.0.1:8080/signal'`
	if got := Analyze([]models.Exchange{
		page("http://app.example.test/call", loop)}); len(got) != 0 {
		t.Errorf("scheme-relative loopback flagged: %+v", got)
	}
}

func TestWave18AliasAndShadow(t *testing.T) {
	counted := []string{
		`const {RTCPeerConnection:PC}=window.window; new PC()`,
		`const {RTCPeerConnection:PC}=globalThis.self; new PC()`,
		`const RTCPeerConnection=((window.RTCPeerConnection)); new RTCPeerConnection()`,
		`const RTCPeerConnection=window.window.RTCPeerConnection; new RTCPeerConnection()`,
	}
	for _, body := range counted {
		got := wave18Entries(body)
		if len(got) != 1 || got[0].Verdict != VerdictPeerConnection ||
			got[0].Hits != 1 {
			t.Errorf("missed %q: %+v", body, got)
		}
	}
	shadowed := []string{
		`import {x as RTCPeerConnection} from 'm'; new RTCPeerConnection()`,
		`import * as RTCPeerConnection from 'm'; new RTCPeerConnection()`,
		`const [RTCPeerConnection]=arr; new RTCPeerConnection()`,
		`const {RTCPeerConnection:PC}=window.foo; new PC()`,
	}
	for _, body := range shadowed {
		if got := wave18Entries(body); len(got) != 0 {
			t.Errorf("shadow/member flagged %q: %+v", body, got)
		}
	}
}
