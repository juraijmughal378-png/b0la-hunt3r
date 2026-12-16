package protopollution

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2026-12-16 (Week-5 FP-killer): key matching
// is exact, as JavaScript property access is — a key with
// surrounding spaces or literal quotes is a different key
// and pollutes nothing, and an unbalanced bracket is not a
// path step. Bugs were confirmed failing before fixes.

func TestHardeningSpacedAndQuotedKeysNotPollution(t *testing.T) {
	bodies := []string{
		`{" __proto__ ": {"x": 1}}`,
		`{"__proto__ ": {"x": 1}}`,
		`{"'__proto__'": {"x": 1}}`,
		`{"\"__proto__\"": {"x": 1}}`,
		`{"a. __proto__": 1}`,
		`{"a.__proto__ ": 1}`,
		`{"constructor": {" prototype": 1}}`,
		`{"__proto__\u0000": 1}`,
		// Fullwidth underscore lookalike.
		"{\"\uff3f\uff3fproto\uff3f\uff3f\": 1}",
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/x", 200, body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %s entries = %+v, want none", body, entries)
		}
	}
	// Same shapes as query/form parameter names.
	for _, body := range []string{
		"+__proto__=1",         // '+' decodes to a leading space
		"a[%20__proto__%20]=1", // spaced bracket step
		"a[__proto__=1",        // unbalanced bracket
		"a.__proto__]=1",       // stray closing bracket
		"]__proto__[=1",        // brackets the wrong way round
		"constructor[prototype=1",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/x", 200, body),
		})
		if len(entries) != 0 {
			t.Fatalf("form body %s entries = %+v, want none", body, entries)
		}
	}
}

// True positives must survive exact matching: quoted bracket
// steps are the documented path spelling, unicode-escaped
// JSON keys decode to the key, and nesting through arrays
// still counts.
func TestHardeningExactKeyTruePositives(t *testing.T) {
	cases := []struct{ body, key string }{
		{`{"a[\"__proto__\"]": 1}`, KeyProto},
		{`{"a['__proto__']": 1}`, KeyProto},
		{`{"\u005f\u005fproto\u005f\u005f": {"x": 1}}`, KeyProto},
		{`{"items": [{"__proto__": {"x": 1}}]}`, KeyProto},
		{`{"a[constructor][prototype]": 1}`, KeyConstructorPrototype},
		{`{"constructor.prototype": {"x": 1}}`, KeyConstructorPrototype},
		{"a[\"__proto__\"]=1", KeyProto},
		{"__proto__=1", KeyProto},
	}
	for _, tc := range cases {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/x", 200, tc.body),
		}))
		if e.Key != tc.key {
			t.Fatalf("body %s key = %s, want %s", tc.body, e.Key, tc.key)
		}
	}
}

// Boundary/huge/encoding shapes: a huge benign body with the
// key at the end, many repeated keys folding to one hit,
// invalid UTF-8, and duplicate JSON keys.
func TestHardeningBoundaryShapes(t *testing.T) {
	// Huge form body, pollution key last: seen once.
	huge := strings.Repeat("field=value&", 20000) + "__proto__[x]=1"
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/x", 200, huge),
	}))
	if e.Key != KeyProto || e.Hits != 1 {
		t.Fatalf("huge form entry = %+v", e)
	}
	// Repeated keys in one exchange fold to one hit.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/x", 200,
			"__proto__=1&__proto__=2&a.__proto__=3"),
	}))
	if e.Hits != 1 {
		t.Fatalf("repeated key hits = %d", e.Hits)
	}
	// Duplicate JSON keys: the pollution key is still a key.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/x", 200,
			`{"a": 1, "__proto__": {"x": 1}, "__proto__": {"y": 2}}`),
	}))
	if e.Key != KeyProto {
		t.Fatalf("duplicate key entry = %+v", e)
	}
	// Invalid UTF-8 and NULs do not panic and do not invent
	// a key.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/x", 200,
			"\x00\xff=__proto__"),
	})
	if len(entries) != 0 {
		t.Fatalf("invalid utf8 entries = %+v", entries)
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("nil entries = %+v", entries)
	}
}
