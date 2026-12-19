package corspreflight

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 adversarial hardening: identity/method/
// endpoint folding and leakage, unlabelled preflights,
// origin-parameter spellings, reflection shapes.

func TestH19IdentityFoldingAndLeakage(t *testing.T) {
	// Case/fullwidth/format spellings of one identity
	// must aggregate, not fabricate multi-identity.
	e := only(t, Analyze([]models.Exchange{
		ex("Alice", "OPTIONS", "https://api.example.test/items", 204, "", ""),
		ex("alice", "OPTIONS", "https://api.example.test/items", 204, "", ""),
		ex("ａｌｉｃｅ", "OPTIONS", "https://api.example.test/items", 204, "", ""),
		ex("alice\u202e", "OPTIONS", "https://api.example.test/items", 204, "", ""),
		ex("alice\u00ad", "OPTIONS", "https://api.example.test/items", 204, "", ""),
		ex("аlice", "OPTIONS", "https://api.example.test/items", 204, "", ""),
	}))
	if e.Verdict != VerdictPreflightServed || len(e.Identities) != 1 {
		t.Fatalf("identity spellings split: %+v", e)
	}
	if strings.ContainsAny(e.Detail(), "\u202e\u00ad") {
		t.Fatalf("format char in detail: %q", e.Detail())
	}
	// Secret/email/long labels never print, and two
	// distinct secret labels do not merge.
	long := strings.Repeat("z", 500)
	entries := Analyze([]models.Exchange{
		ex("sk-live-FAKESECRET1", "OPTIONS", "https://api.example.test/items", 204, "", ""),
		ex("sk-live-FAKESECRET2", "OPTIONS", "https://api.example.test/items", 204, "", ""),
		ex("alice@corp.example.test", "OPTIONS", "https://api.example.test/other", 204, "", ""),
		ex(long, "OPTIONS", "https://api.example.test/third", 204, "", ""),
	})
	for _, en := range entries {
		blob := en.Detail() + strings.Join(en.Identities, ",")
		for _, bad := range []string{"FAKESECRET", "alice@corp", long} {
			if strings.Contains(blob, bad) {
				t.Fatalf("label leaked %q: %+v detail=%q", bad, en, en.Detail())
			}
		}
	}
	foundMulti := false
	for _, en := range entries {
		if en.Endpoint == "https://api.example.test/items" &&
			en.Verdict == VerdictPreflightServedMultiIdentity {
			foundMulti = true
		}
	}
	if !foundMulti {
		t.Fatalf("distinct secret labels merged: %+v", entries)
	}
}

func TestH19UnlabelledPreflightServed(t *testing.T) {
	// A served OPTIONS with no identity label (or only
	// invisible labels) is still a served preflight.
	e := only(t, Analyze([]models.Exchange{
		ex("", "OPTIONS", "https://api.example.test/items", 204, "", ""),
	}))
	if e.Verdict != VerdictPreflightServed || e.Hits != 1 {
		t.Fatalf("unlabelled served entry = %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("\u2060\u202e", "OPTIONS", "https://api.example.test/items", 200, "", ""),
	}))
	if e.Verdict != VerdictPreflightServed || len(e.Identities) != 0 {
		t.Fatalf("invisible-label served entry = %+v", e)
	}
}

func TestH19MethodFoldingAndLeakage(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "ＯＰＴＩＯＮＳ", "https://api.example.test/items", 204, "", ""),
		ex("bob", "ОPTIONS", "https://api.example.test/items", 204, "", ""),
	}))
	if e.Verdict != VerdictPreflightServedMultiIdentity || e.Method != "OPTIONS" {
		t.Fatalf("lookalike OPTIONS missed: %+v", e)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "Bearer sk-live-FAKESECRET9",
			"https://api.example.test/x?origin="+testOrigin, 200, "", "seen "+testOrigin),
		ex("alice", strings.Repeat("M", 500),
			"https://api.example.test/y?origin="+testOrigin, 200, "", "seen "+testOrigin),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, en := range entries {
		if strings.Contains(en.Method+en.Detail(), "FAKESECRET") ||
			len(en.Method) > 32 {
			t.Fatalf("method leaked/unbounded: %+v", en)
		}
	}
}

func TestH19EndpointFoldingAndLeakage(t *testing.T) {
	// Leading-zero ports and loopback spellings group.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "https://api.example.test:0443/items", 204, "", ""),
		ex("bob", "OPTIONS", "https://api.example.test/items", 204, "", ""),
	}))
	if e.Verdict != VerdictPreflightServedMultiIdentity {
		t.Fatalf("leading-zero default port split: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "http://localhost:8080/items", 204, "", ""),
		ex("bob", "OPTIONS", "http://127.0.0.1:8080/items", 204, "", ""),
		ex("carol", "OPTIONS", "http://[::1]:8080/items", 204, "", ""),
	}))
	if e.Hits != 3 || e.Verdict != VerdictPreflightServedMultiIdentity {
		t.Fatalf("loopback spellings split: %+v", e)
	}
	// Out-of-range port is a malformed recording.
	if entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "https://api.example.test:99999/items", 204, "", ""),
	}); len(entries) != 0 {
		t.Fatalf("out-of-range port minted entry: %+v", entries)
	}
	// Backslash/fullwidth/format path spellings group.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", `https://api.example.test/api\items`, 204, "", ""),
		ex("bob", "OPTIONS", "https://api.example.test/api/items", 204, "", ""),
		ex("carol", "OPTIONS", "https://api.example.test/api/ｉｔｅｍｓ", 204, "", ""),
		ex("dave", "OPTIONS", "https://api.example.test/api/it\u200bems", 204, "", ""),
	}))
	if e.Hits != 4 || e.Endpoint != "https://api.example.test/api/items" {
		t.Fatalf("path spellings split: %+v", e)
	}
	// Token subdomain, param-wrapped secret and a huge
	// segment never print verbatim.
	long := strings.Repeat("q", 500)
	entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "https://sk-live-FAKESECRET3.example.test/items", 204, "", ""),
		ex("alice", "OPTIONS", "https://api.example.test/reset/{sk-live-FAKESECRET4}", 204, "", ""),
		ex("alice", "OPTIONS", "https://api.example.test/"+long, 204, "", ""),
	})
	for _, en := range entries {
		if strings.Contains(en.Endpoint+en.Detail(), "FAKESECRET") ||
			strings.Contains(en.Endpoint, long) {
			t.Fatalf("endpoint leaked: %+v", en)
		}
	}
}

func TestH19OriginParamSpellings(t *testing.T) {
	cases := []struct{ name, url, body string }{
		{"bracket query", "http://lab/api/echo?data[origin]=" + testOrigin, ""},
		{"allowed_origins", "http://lab/api/echo?allowed_origins=" + testOrigin, ""},
		{"acao long form", "http://lab/api/echo?access_control_allow_origin=" + testOrigin, ""},
		{"fullwidth key", "http://lab/api/echo?ｏｒｉｇｉｎ=" + testOrigin, ""},
		{"homoglyph key", "http://lab/api/echo?оrigin=" + testOrigin, ""},
		{"bom json", "http://lab/api/echo", "\ufeff{\"origin\":\"" + testOrigin + "\"}"},
		{"duplicate json keys", "http://lab/api/echo",
			`{"origin":"` + testOrigin + `","origin":"https://good.example"}`},
		{"nested origin url", "http://lab/api/echo",
			`{"origin":{"url":"` + testOrigin + `"}}`},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", tc.url, 200, tc.body, "seen "+testOrigin),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
			t.Errorf("%s: entries = %+v, want origin_param_reflected", tc.name, entries)
		}
	}
	// Lookalike names stay quiet.
	for _, name := range []string{"original", "originator", "data[original]"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/api/echo?"+name+"="+testOrigin,
				200, "", "seen "+testOrigin),
		})
		if len(entries) != 0 {
			t.Errorf("%s: lookalike counted: %+v", name, entries)
		}
	}
}

func TestH19ReflectionShapes(t *testing.T) {
	cases := []struct{ name, url, body string }{
		{"localhost with port",
			"http://lab/api/echo?origin=http://localhost:3000",
			`{"origin":"http://localhost:3000"}`},
		{"trailing slash value",
			"http://lab/api/echo?origin=https://evil.example/",
			`{"origin":"https://evil.example"}`},
		{"uppercase value, lowercase echo",
			"http://lab/api/echo?origin=HTTPS://EVIL.EXAMPLE",
			`{"origin":"https://evil.example"}`},
		{"percent-encoded echo",
			"http://lab/api/echo?origin=" + testOrigin,
			`{"next":"https%3A%2F%2Fevil.example"}`},
		{"entity echo",
			"http://lab/api/echo?origin=" + testOrigin,
			`{"origin":"https:&#x2f;&#x2f;evil.example"}`},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", tc.url, 200, "", tc.body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
			t.Errorf("%s: entries = %+v, want origin_param_reflected", tc.name, entries)
		}
	}
}

func TestH19DetailHandBuiltLeakage(t *testing.T) {
	e := Entry{
		Method:     "Bearer sk-live-FAKESECRET5",
		Endpoint:   "https://user:FAKESECRET6@api.example.test/items?token=FAKESECRET7#frag",
		Verdict:    VerdictPreflightServed,
		Identities: []string{"sk-live-FAKESECRET8", "alice\nFAKE"},
		Hits:       1, Statuses: []int{204},
	}
	d := e.Detail()
	if strings.Contains(d, "FAKESECRET") || strings.Contains(d, "\n") {
		t.Fatalf("hand-built detail leaked: %q", d)
	}
	// Ordinary entries render unchanged.
	normal := Entry{Method: "OPTIONS", Endpoint: "https://api.example.test/items",
		Verdict: VerdictPreflightServed, Identities: []string{"alice"},
		Hits: 1, Statuses: []int{204}}
	if !strings.Contains(normal.Detail(), "OPTIONS https://api.example.test/items") ||
		!strings.Contains(normal.Detail(), "alice") {
		t.Fatalf("normal detail mangled: %q", normal.Detail())
	}
}
