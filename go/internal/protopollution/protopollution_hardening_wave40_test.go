package protopollution

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 40: endpoint canonicalisation (trailing
// dot, default port, matrix params, scheme-relative),
// identity/method padding, benign shapes quiet, escape
// spellings loud, huge benign bodies cheap and safe.

func TestWave40EndpointCanonicalisation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test./v1/config", 200, `{"__proto__":{}}`),
		ex("bob", "POST", "https://api.example.test:443/v1/config", 200, `{"__proto__":{}}`),
	})
	e := only(t, entries)
	if e.Hits != 2 || e.Endpoint != "https://api.example.test/v1/config" {
		t.Fatalf("canonical endpoint entry = %+v", e)
	}
	// Non-default port stays distinct.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test:8443/v1/config", 200, `{"__proto__":{}}`),
		ex("alice", "POST", "https://api.example.test/v1/config", 200, `{"__proto__":{}}`),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-port merged entries = %+v", entries)
	}
	// Matrix parameter values and userinfo never print.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST",
			"https://user:SHORTSECRET@api.example.test/v1/config;jsessionid=SHORTSECRET2",
			200, `{"__proto__":{}}`)})
	e = only(t, entries)
	if strings.Contains(e.Endpoint+e.Detail(), "SHORTSECRET") {
		t.Fatalf("secret leaked: %+v", e)
	}
	if e.Endpoint != "https://api.example.test/v1/config" {
		t.Fatalf("endpoint = %q", e.Endpoint)
	}
	// Scheme-relative recording templates cleanly.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "//api.example.test/v1/config", 200, `{"__proto__":{}}`)})
	e = only(t, entries)
	if strings.HasPrefix(e.Endpoint, "://") {
		t.Fatalf("scheme-relative endpoint = %q", e.Endpoint)
	}
}

func TestWave40IdentityMethodPadding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex(" alice\nFAKE loud line", " po\x00st ",
			"https://api.example.test/v1/config", 200, `{"__proto__":{}}`),
		ex("alice", "POST", "https://api.example.test/v1/config", 200, `{"__proto__":{}}`),
		ex("", "POST", "https://api.example.test/v1/config", 200, `{"__proto__":{}}`),
	})
	e := only(t, entries)
	if e.Hits != 3 || e.Method != "POST" {
		t.Fatalf("entry = %+v", e)
	}
	if strings.Contains(e.Detail(), "\n") {
		t.Fatalf("detail injection: %q", e.Detail())
	}
	for _, id := range e.Identities {
		if id == "" || id != strings.TrimSpace(id) {
			t.Fatalf("identity not normalised: %q", e.Identities)
		}
	}
}

func TestWave40BenignShapesQuiet(t *testing.T) {
	for name, tc := range map[string]models.Exchange{
		"value only":   ex("alice", "POST", "https://api.example.test/x", 200, `{"note":"__proto__"}`),
		"prose":        ex("alice", "POST", "https://api.example.test/x", 200, `the __proto__ key is dangerous`),
		"xml":          ex("alice", "POST", "https://api.example.test/x", 200, `<root><__proto__>x</__proto__></root>`),
		"fragment":     ex("alice", "POST", "https://api.example.test/x?y=1#__proto__=1", 200, ``),
		"query value":  ex("alice", "POST", "https://api.example.test/x?note=__proto__", 200, ``),
		"case variant": ex("alice", "POST", "https://api.example.test/x", 200, `{"__Proto__":{}}`),
		"lookalike":    ex("alice", "POST", "https://api.example.test/x", 200, `{"__proto__x":{},"x__proto__":{}}`),
	} {
		if entries := Analyze([]models.Exchange{tc}); len(entries) != 0 {
			t.Fatalf("%s entries = %+v, want none", name, entries)
		}
	}
}

func TestWave40EscapeSpellingsLoud(t *testing.T) {
	for name, tc := range map[string]models.Exchange{
		"double-encoded query": ex("alice", "POST",
			"https://api.example.test/x?%255f%255fproto%255f%255f%5bpolluted%5d=1", 200, ``),
		"bracket quoted form": ex("alice", "POST", "https://api.example.test/x", 200,
			`a["__proto__"][polluted]=1`),
		"constructor bracket": ex("alice", "POST", "https://api.example.test/x", 200,
			`{"constructor[prototype][polluted]":1}`),
		"unicode key": ex("alice", "POST", "https://api.example.test/x", 200,
			`{"a":{"\u005f\u005fproto\u005f\u005f":{}}}`),
	} {
		entries := Analyze([]models.Exchange{tc})
		if len(entries) != 1 || entries[0].Verdict != VerdictProtoKeyServed {
			t.Fatalf("%s entries = %+v", name, entries)
		}
	}
}

func TestWave40HugeBenignAndDeterminism(t *testing.T) {
	// Huge benign JSON with the keyword only in a value.
	body := `{"note":"` + strings.Repeat("__proto__ ", 30000) + `"}`
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/x", 200, body)}); len(entries) != 0 {
		t.Fatalf("huge benign entries = %+v", entries)
	}
	// Huge form body, benign names.
	body = strings.Repeat("field=value&", 50000)
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/x", 200, body)}); len(entries) != 0 {
		t.Fatalf("huge form entries = %+v", entries)
	}
	// Deep nesting and malformed shapes: no panic.
	for _, b := range []string{
		strings.Repeat("[", 5000) + strings.Repeat("]", 5000),
		`{"__proto__":`, "\x00\xff", strings.Repeat("a[", 20000),
	} {
		_ = Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/x", 200, b)})
	}
	in := []models.Exchange{
		ex("bob", "POST", "https://api.example.test/x", 403, `{"__proto__":{"k":"SECRETVAL"}}`),
		ex("alice", "POST", "https://api.example.test/x", 200, `{"__proto__":{}}`),
	}
	first, second := Analyze(in), Analyze(in)
	if len(first) != 1 || first[0].Detail() != second[0].Detail() ||
		strings.Contains(first[0].Detail(), "SECRETVAL") {
		t.Fatalf("determinism/secret: %+v", first)
	}
}
