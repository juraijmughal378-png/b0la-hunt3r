package hpp

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestJSONEscapeDecoding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Every simple escape decodes; the two copies differ.
		ex("alice", "POST", "https://api.example.test/v1/a", 200,
			`{"tag": "\"\\\/\b\f\n\r\t", "tag": "plain"}`),
		// Hex escapes are case-insensitive: same value.
		ex("alice", "POST", "https://api.example.test/v1/b", 200,
			`{"tag": "\u00e9", "tag": "\u00E9"}`),
		// Lone surrogates decode to U+FFFD: a lone high and a
		// lone low therefore compare equal.
		ex("alice", "POST", "https://api.example.test/v1/c", 200,
			`{"tag": "\ud83d", "tag": "\ude00"}`),
		// High surrogate followed by a non-low escape: the
		// second escape is re-read on its own (FFFD + "A"),
		// which differs from a lone high surrogate.
		ex("alice", "POST", "https://api.example.test/v1/d", 200,
			`{"tag": "\ud83dA", "tag": "\ud83d"}`),
	})
	if find(entries, VerdictDuplicated, "tag", SourceJSON) == nil {
		t.Fatalf("escape copies must flag: %+v", entries)
	}
	// /a and /d flag; /b and /c are same-value. Templates
	// differ, so two entries.
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestJSONScannerMalformedEdges(t *testing.T) {
	bodies := []string{
		`{"tag": "abc\`,                        // backslash at end of input
		"{\"tag\": \"a\x01b\"}",                // raw control character
		`{"tag": "abc}`,                        // unterminated string
		`{"tag": "\u00zz", "tag": "x"}`,        // bad hex digits
		`{"tag": "\u0`,                         // truncated hex escape
		`{"tag":`,                              // value missing at end of input
		`{"tag": -`,                            // number cut off after minus
		`{"tag": 1e+}`,                         // exponent sign without digits
		`{"cfg": {bad}, "tag": 1, "tag": 2}`,   // nested unquoted key
		`{"cfg": {"a" 1}, "tag": 1, "tag": 2}`, // nested missing colon
		`{"cfg": [1 2], "tag": 1, "tag": 2}`,   // nested missing comma
		`{"cfg": {"a": 1 "b": 2}, "tag": 1, "tag": 2}`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			exCT("alice", "POST", "https://api.example.test/v1/x", 200, body, "application/json"),
		})
		if len(entries) != 0 {
			t.Fatalf("malformed %q must be ignored: %+v", body, entries)
		}
	}
	// Nesting past the depth cap is malformed, not a crash.
	deep := `{"tag": ` + strings.Repeat("[", 150) + strings.Repeat("]", 150) + `, "tag": 1}`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/x", 200, deep),
	})
	if len(entries) != 0 {
		t.Fatalf("over-deep body must be ignored: %+v", entries)
	}
}

func TestJSONEmptyNestedAndCompositeEscapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Empty nested object/array values are valid; the
		// top-level duplicate still flags.
		ex("alice", "POST", "https://api.example.test/v1/a", 200,
			`{"cfg": {}, "arr": [], "tag": 1, "tag": 2}`),
		// Whitespace inside a string in a composite value is
		// content, not formatting: these copies differ.
		ex("alice", "POST", "https://api.example.test/v1/b", 200,
			`{"cfg": {"a": "x\" y"}, "cfg": {"a": "x\"  y"}}`),
		// Identical escaped composites compare equal.
		ex("alice", "POST", "https://api.example.test/v1/c", 200,
			`{"cfg": {"a": "x\" y"}, "cfg": { "a" : "x\" y" }}`),
	})
	if e := find(entries, VerdictDuplicated, "tag", SourceJSON); e == nil {
		t.Fatalf("tag duplicate: %+v", entries)
	}
	if e := find(entries, VerdictDuplicated, "cfg", SourceJSON); e == nil || e.Hits != 1 {
		t.Fatalf("cfg must flag once (from /b): %+v", entries)
	}
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestMalformedURLStillInventoriesBody(t *testing.T) {
	// An unparseable URL yields no query parameters and a
	// root template, but a body duplicate is still real.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/%zz", 200, "id=1&id=2"),
	})
	if len(entries) != 1 || entries[0].Template != "/" ||
		entries[0].Verdict != VerdictSecurityDuplicated {
		t.Fatalf("entries=%+v", entries)
	}
}
