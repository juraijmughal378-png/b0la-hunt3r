package corspreflight

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave35 second pass (2026-12-20): reviewer re-check of the
// wave7 hardening. A deep JSON sibling must not hide a later
// origin, malformed JSON keeps no partial values, reflection
// spellings compose (default port + trailing slash, bare
// host, leading-zero port, entity/percent escapes), generic
// *origin parameter names count, backslash and unicode-dot
// hosts group with the plain spelling, loopback spellings
// canonicalise, two-word identities stay distinct, and a
// punctuated method cannot pose as OPTIONS.
func TestWave35DeepJSONSiblingBeforeOrigin(t *testing.T) {
	deep := strings.Repeat("[", 5000) + strings.Repeat("]", 5000)
	body := `{"x":` + deep + `,"origin":"https://evil.example.test"}`
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/items", 200, body,
			"allowed https://evil.example.test")}))
	if e.Verdict != VerdictOriginParamReflected {
		t.Fatalf("origin after deep sibling lost: %+v", e)
	}
	// Malformed JSON: no partial values survive.
	bad := `{"origin":"https://evil.example.test","x":}`
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/items", 200, bad,
			"allowed https://evil.example.test")}); len(entries) != 0 {
		t.Fatalf("malformed JSON minted entry: %+v", entries)
	}
}

func TestWave35ReflectionSpellingsCompose(t *testing.T) {
	cases := []struct{ name, url, resp string }{
		{"default port and slash dropped",
			"https://api.example.test/i?origin=https://evil.example.test:443/",
			"allowed https://evil.example.test end"},
		{"leading-zero default port",
			"https://api.example.test/i?origin=https://evil.example.test:0443",
			"allowed https://evil.example.test end"},
		{"bare host default port",
			"https://api.example.test/i?origin=evil.example.test:443",
			"allowed evil.example.test end"},
		{"bare host trailing dot",
			"https://api.example.test/i?origin=evil.example.test.",
			"allowed evil.example.test end"},
		{"named entities",
			"https://api.example.test/i?origin=https://evil.example.test",
			"https&colon;&sol;&sol;evil&period;example&period;test"},
		{"percent-encoded host dot",
			"https://api.example.test/i?origin=https://evil.example.test",
			"https://evil%2eexample.test"},
		{"js hex escape",
			"https://api.example.test/i?origin=https://evil.example.test",
			`https:\x2f\x2fevil.example.test`},
		{"callback_origin param",
			"https://api.example.test/i?callback_origin=https://evil.example.test",
			"allowed https://evil.example.test end"},
		{"trusted-origin param",
			"https://api.example.test/i?trusted-origin=https://evil.example.test",
			"allowed https://evil.example.test end"},
		{"origin_whitelist param",
			"https://api.example.test/i?origin_whitelist=https://evil.example.test",
			"allowed https://evil.example.test end"},
	}
	for _, c := range cases {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", c.url, 200, "", c.resp)}))
		if e.Verdict != VerdictOriginParamReflected {
			t.Fatalf("%s: %+v", c.name, e)
		}
	}
	// "original" is not an origin parameter.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://api.example.test/i?original_url=https://evil.example.test",
			200, "", "allowed https://evil.example.test end")}); len(entries) != 0 {
		t.Fatalf("original_url minted entry: %+v", entries)
	}
}

func TestWave35OriginObjectHostKey(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/items", 200,
			`{"origin":{"host":"evil.example.test"}}`,
			"allowed evil.example.test end")}))
	if e.Verdict != VerdictOriginParamReflected {
		t.Fatalf("origin.host lost: %+v", e)
	}
}

func TestWave35HostSpellingsGroup(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", `https:\\api.example.test\items`, 204, "", ""),
		ex("bob", "OPTIONS", "https://api。example.test/items", 204, "", ""),
		ex("carol", "OPTIONS", "//api%2eexample.test/items", 204, "", ""),
		ex("dave", "OPTIONS", "https://api.example.te\tst/items", 204, "", ""),
	})
	// Backslash and unicode-dot spellings are the https
	// endpoint; the scheme-relative percent-host one is its
	// own endpoint and must not be dropped.
	if len(entries) != 2 {
		t.Fatalf("host spellings: %+v", entries)
	}
	found := map[string]Entry{}
	for _, e := range entries {
		found[e.Endpoint] = e
	}
	if e := found["https://api.example.test/items"]; e.Verdict != VerdictPreflightServedMultiIdentity || e.Hits != 3 {
		t.Fatalf("https spellings not grouped: %+v", entries)
	}
	if e := found["//api.example.test/items"]; e.Verdict != VerdictPreflightServed {
		t.Fatalf("scheme-relative percent host lost: %+v", entries)
	}
}

func TestWave35LoopbackAndPortZero(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "http://127.1/items", 204, "", ""),
		ex("bob", "OPTIONS", "http://0x7f.0.0.1/items", 204, "", ""),
	}))
	if e.Endpoint != "http://localhost/items" ||
		e.Verdict != VerdictPreflightServedMultiIdentity {
		t.Fatalf("loopback spellings: %+v", e)
	}
	// Port 0 is not the default port: it must not merge
	// into the plain endpoint.
	entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "https://api.example.test:0/items", 204, "", ""),
		ex("alice", "OPTIONS", "https://api.example.test/items", 204, "", ""),
	})
	if len(entries) != 2 {
		t.Fatalf("port 0 merged into default: %+v", entries)
	}
}

func TestWave35TwoWordIdentitiesDistinct(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice smith", "OPTIONS", "https://api.example.test/items", 204, "", ""),
		ex("alice jones", "OPTIONS", "https://api.example.test/items", 204, "", ""),
	}))
	if e.Verdict != VerdictPreflightServedMultiIdentity || len(e.Identities) != 2 {
		t.Fatalf("two-word identities merged: %+v", e)
	}
}

func TestWave35PunctuatedMethodNotOptions(t *testing.T) {
	for _, method := range []string{"OPT IONS", "O.P.T.I.O.N.S", "OPTIONS."} {
		if entries := Analyze([]models.Exchange{
			ex("alice", method, "https://api.example.test/items", 204, "", "")}); len(entries) != 0 {
			t.Fatalf("%q posed as OPTIONS: %+v", method, entries)
		}
	}
	// Surrounding whitespace still counts.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", " options ", "https://api.example.test/items", 204, "", "")}))
	if e.Verdict != VerdictPreflightServed {
		t.Fatalf("whitespace OPTIONS lost: %+v", e)
	}
}

func TestWave35CredentialPairSegmentRedacted(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS",
			"https://api.example.test/items/api_key=huntersecret", 204, "", "")}))
	if strings.Contains(e.Endpoint, "huntersecret") ||
		strings.Contains(e.Detail(), "huntersecret") {
		t.Fatalf("credential segment leaked: %+v %q", e, e.Detail())
	}
}
