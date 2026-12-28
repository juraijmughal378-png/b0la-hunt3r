package debugpath

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave J (2026-12-28): underscore/camel alias spellings of
// hyphenated debug surfaces, separator lookalikes, tag /
// filler invisibles and legacy %u / overlong-UTF-8 encodings
// must not dodge the inventory; near-misses stay quiet.
func TestReview20261228AliasAndDisguisedSegments(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/api_docs", KindAPIDocs},
		{"/apiDocs", KindAPIDocs},
		{"/server_status", KindServerStatus},
		{"/serverStatus", KindServerStatus},
		{"/heap_dump", KindHeapdump},
		{"/php_info", KindPHPInfo},
		{"/__debug__", KindDebug},
		{"/_actuator", KindActuator},
		{"/api\u2010docs", KindAPIDocs},
		{"/\u2024env", KindDotEnv},
		{"/act\U000e0062uator", KindActuator}, // tag character
		{"/act\u115fuator", KindActuator},     // Hangul filler
		{"/%u0061ctuator", KindActuator},      // IIS %u encoding
		{"/api%u002factuator", KindActuator},
		{"/api%c0%afactuator", KindActuator}, // overlong UTF-8 slash
		{"/%c0%aeenv", KindDotEnv},           // overlong UTF-8 dot
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+tc.path, 200)})
		if len(entries) != 1 || entries[0].Kind != tc.kind || entries[0].Verdict != VerdictServed {
			t.Errorf("%s: %+v, want one served %s", tc.path, entries, tc.kind)
		}
	}
	for _, path := range []string{
		"/api_docs2", "/server_statusx", "/__debugger__",
		"/environmental", "/api%u002fusers", "/.env.example",
		"/trace_id", "/api", "/%25u0061ctuator",
	} {
		if got := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+path, 200)}); len(got) != 0 {
			t.Errorf("control %s: %+v, want none", path, got)
		}
	}
}

// Credential/PII echo honesty: a key id in a non-first host
// label, a token subdomain, double-encoded / hyphen-variant
// secret segments, percent-encoded email labels, IPv6 zone
// ids and encoded secrets in a hand-built Detail must never
// print; distinct secret hosts must not pool.
func TestReview20261228SecretEchoAndHostPooling(t *testing.T) {
	fake := "SHORT" + "FAKE" + "VALUE"
	keyA := "AK" + "IA" + "1234567890" + "ABCDEF"
	keyB := "AK" + "IA" + "0987654321" + "FEDCBA"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://x."+keyA+".example.test/actuator", 403),
		ex("bob", "GET", "https://x."+keyB+".example.test/actuator", 200),
	})
	if len(entries) != 2 {
		t.Errorf("key hosts pooled: %+v, want 2 entries", entries)
	}
	for _, e := range entries {
		if strings.Contains(strings.ToLower(e.Endpoint+e.Detail()), strings.ToLower(keyA)) || strings.Contains(strings.ToLower(e.Endpoint+e.Detail()), strings.ToLower(keyB)) {
			t.Errorf("key host leaked: %+v", e)
		}
	}
	tokenLabel := "0123456789" + "abcdef" + "0123456789" + "abcdef"
	entries = Analyze([]models.Exchange{ex("alice", "GET", "https://"+tokenLabel+".example.test/actuator", 200)})
	if len(entries) != 1 || strings.Contains(strings.ToLower(entries[0].Endpoint+entries[0].Detail()), tokenLabel) {
		t.Errorf("token subdomain leaked: %+v", entries)
	}
	doubleSeg := "%2573" + "k%252d" + "live" + fake
	hyphenSeg := "sk" + "\u2010" + "live" + fake
	for _, seg := range []string{doubleSeg, hyphenSeg} {
		entries = Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/"+seg+"/actuator", 200)})
		if len(entries) != 1 || strings.Contains(entries[0].Endpoint+entries[0].Detail(), fake) {
			t.Errorf("secret segment leaked: %+v", entries)
		}
	}
	for _, label := range []string{"alice%40example.test", "%2573" + "k%252d" + "live" + fake} {
		entries = Analyze([]models.Exchange{ex(label, "GET", "https://lab.test/actuator", 200)})
		if len(entries) != 1 {
			t.Fatalf("label: %+v", entries)
		}
		blob := strings.Join(entries[0].Identities, ",") + "|" + entries[0].Detail()
		if strings.Contains(blob, "alice") || strings.Contains(blob, fake) {
			t.Errorf("label leaked: %s", blob)
		}
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://[::1%25"+fake+"]/actuator", 200),
		ex("bob", "GET", "https://[::1%25other"+fake+"]/actuator", 403),
	})
	if len(entries) != 2 {
		t.Errorf("zone hosts: %+v, want 2 entries", entries)
	}
	for _, e := range entries {
		if strings.Contains(strings.ToLower(e.Endpoint+e.Detail()), strings.ToLower(fake)) {
			t.Errorf("zone leaked: %+v", e)
		}
	}
	// Hand-built Detail: single-encoded secret segment and
	// authority must not print in encoded form either.
	encoded := "%73" + "k-" + "live" + fake
	for _, endpoint := range []string{
		"https://lab.test/" + encoded + "/actuator",
		"https://" + encoded + ".example.test/actuator",
	} {
		e := Entry{Method: "GET", Endpoint: endpoint, Verdict: VerdictServed,
			Kind: KindActuator, Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
		if d := e.Detail(); strings.Contains(d, fake) || strings.Contains(d, encoded) {
			t.Errorf("hand-built detail leaked: %s", d)
		}
	}
	// Positive controls: ordinary route/host words survive.
	entries = Analyze([]models.Exchange{ex("alice", "GET", "https://api.example.test/risk-management/actuator", 200)})
	if len(entries) != 1 || !strings.Contains(entries[0].Endpoint, "api.example.test/risk-management/actuator") {
		t.Errorf("control: %+v", entries)
	}
}
