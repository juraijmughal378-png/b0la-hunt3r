package piileak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were the sort's template/method
// tiebreaks, the walk depth cap, the walk/walkNamed
// value-Object cases, valueShape's phone branch, and
// templateOf's unparseable URL.
//
// The node-count cap (maxWalkNodes) is not pinned:
// reaching it needs a 10,000-node body and its only
// observable effect is a time bound, not a verdict.
func TestSortTemplateAndMethodTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/users", 200, `{"password": "hunter2hunter2"}`),
		ex("alice", "GET", "https://api.example.test/v1/users", 200, `{"password": "hunter2hunter2"}`),
		ex("alice", "GET", "https://api.example.test/v1/admins", 200, `{"password": "hunter2hunter2"}`),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(entries))
	}
	// Same verdict (secret field): template, then method.
	if entries[0].Template != "/v1/admins/{id}" && entries[0].Template != "/v1/admins" {
		t.Fatalf("first template = %s", entries[0].Template)
	}
	if entries[1].Method != "GET" || entries[2].Method != "POST" {
		t.Fatalf("method order = %s, %s", entries[1].Method, entries[2].Method)
	}
}

func TestWalkDepthCap(t *testing.T) {
	// An email value nested 9 objects deep is past the
	// walk bound (depth 8) and is not detected.
	deep := strings.Repeat(`{"a":`, 9) + `{"note": "user@example.test"}` + strings.Repeat(`}`, 9)
	if entries := Analyze([]models.Exchange{ex("alice", "GET", "https://api.example.test/v1/x", 200, deep)}); len(entries) != 0 {
		t.Fatalf("over-deep entries = %+v, want none", entries)
	}
	// Eight deep is still detected.
	shallow := strings.Repeat(`{"a":`, 8) + `{"note": "user@example.test"}` + strings.Repeat(`}`, 8)
	if entries := Analyze([]models.Exchange{ex("alice", "GET", "https://api.example.test/v1/x", 200, shallow)}); len(entries) != 1 {
		t.Fatalf("depth-8 entries = %+v, want 1", entries)
	}
}

func TestWalkValueObjectCases(t *testing.T) {
	// jsonx.Parse yields *Object; the value-Object
	// branches are defensive duplicates, pinned by
	// direct calls with a constructed value Object.
	nodes := 0
	seen := []string{}
	walk(jsonx.Object{Keys: []string{"note"}, Values: map[string]any{"note": "user@example.test"}}, 0, &nodes, func(field, value string) {
		seen = append(seen, field+"="+value)
	})
	if len(seen) != 1 || seen[0] != "note=user@example.test" {
		t.Fatalf("walk value object = %v", seen)
	}
	nodes = 0
	seen = []string{}
	walkNamed(jsonx.Object{Keys: []string{"note"}, Values: map[string]any{"note": "user@example.test"}}, "contact", 0, &nodes, func(field, value string) {
		seen = append(seen, field+"="+value)
	})
	if len(seen) != 1 || seen[0] != "note=user@example.test" {
		t.Fatalf("walkNamed value object = %v", seen)
	}
}

func TestValueShapePhone(t *testing.T) {
	if shape, loud := valueShape("(555) 123-4567"); shape != "phone" || loud {
		t.Fatalf("phone shape = %q, loud %v", shape, loud)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x", 200, `{"note": "(555) 123-4567"}`),
	})
	if len(entries) != 1 || entries[0].Shape != "phone" || entries[0].Loud {
		t.Fatalf("phone entries = %+v", entries)
	}
}

func TestTemplateOfUnparseable(t *testing.T) {
	if got := templateOf("://bad url"); got != "/" {
		t.Fatalf("unparseable = %q, want /", got)
	}
}

// Walk caps: depth and node limits stop pathological
// bodies (2026-12-12 extra hardening).
func TestWalkCaps(t *testing.T) {
	nodes := maxWalkNodes + 1
	called := false
	walk("value", 0, &nodes, func(field, value string) { called = true })
	if called {
		t.Fatal("walk ignored node cap")
	}
	nodes = 0
	walk("value", maxWalkDepth+1, &nodes, func(field, value string) { called = true })
	if called {
		t.Fatal("walk ignored depth cap")
	}
	nodes = 0
	var fields []string
	walk([]any{"a", []any{"b"}}, 0, &nodes, func(field, value string) {
		fields = append(fields, value)
	})
	if len(fields) != 2 {
		t.Fatalf("walk fields = %v", fields)
	}
}
