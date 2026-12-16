package paramtype

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 12 (2026-12-16).

func hardURL(url string) []models.Exchange {
	return []models.Exchange{{IdentityLabel: "alice", Method: "GET", Status: 200, URL: url}}
}

func TestHardeningNestedOperatorShapes(t *testing.T) {
	for _, url := range []string{
		"https://api.example.test/users?id[foo][$ne]=1",
		"https://api.example.test/users?id[][$ne]=1",
		"https://api.example.test/users?id[$ne][]=1",
		"https://api.example.test/users?a=1;id[$ne]=1",
	} {
		entries := Analyze(hardURL(url))
		if _, ok := verdicts(entries)[VerdictOperatorObject+" id"]; !ok {
			t.Fatalf("%s: nested operator missed: %+v", url, entries)
		}
	}
	// Operators are case-sensitive: $NE is a field name.
	entries := Analyze(hardURL("https://api.example.test/users?id[$NE]=1"))
	if _, ok := verdicts(entries)[VerdictOperatorObject+" id"]; ok {
		t.Fatalf("$NE flagged as operator: %+v", entries)
	}
	// Fullwidth dollar/brackets are not bracket syntax.
	entries = Analyze(hardURL("https://api.example.test/users?id［＄ne］=1"))
	if len(entries) != 0 {
		t.Fatalf("fullwidth bracket flagged: %+v", entries)
	}
	// Double-encoded operator decodes once to a literal
	// %24ne field, not an operator.
	entries = Analyze(hardURL("https://api.example.test/users?id[%2524ne]=1"))
	if _, ok := verdicts(entries)[VerdictOperatorObject+" id"]; ok {
		t.Fatalf("double-encoded operator flagged: %+v", entries)
	}
}

func TestHardeningDuplicateJSONKeys(t *testing.T) {
	// Duplicate keys: parsers disagree first vs last, so a
	// string+number pair in one body is multi-type.
	for _, body := range []string{
		`{"id":"42","id":42}`,
		`{"id":42,"id":"42"}`,
		"\ufeff{\"id\":\"42\",\"id\":42}", // BOM
	} {
		entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
			Status: 200, URL: "https://api.example.test/pay", RequestBody: body}})
		if _, ok := verdicts(entries)[VerdictMultiType+" id"]; !ok {
			t.Fatalf("%q: duplicate-key multi-type missed: %+v", body, entries)
		}
	}
	// Unicode-escaped duplicate key is the same key.
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		Status: 200, URL: "https://api.example.test/pay",
		RequestBody: `{"id":"42","i\u0064":42}`}})
	if _, ok := verdicts(entries)[VerdictMultiType+" id"]; !ok {
		t.Fatalf("escaped duplicate key missed: %+v", entries)
	}
}

func TestHardeningFormAndEmbeddedShapes(t *testing.T) {
	// Semicolon-separated form pair.
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		Status: 200, URL: "https://api.example.test/users",
		RequestBody: "a=1;id[$ne]=1"}})
	if _, ok := verdicts(entries)[VerdictOperatorObject+" id"]; !ok {
		t.Fatalf("form semicolon operator missed: %+v", entries)
	}
	// Embedded JSON with surrounding whitespace / BOM-ish
	// padding still counts; a huge scalar does not crash.
	entries = Analyze(hardURL("https://api.example.test/x?id=" + strings.Repeat("9", 100000)))
	if len(entries) != 0 {
		t.Fatalf("huge scalar flagged: %+v", entries)
	}
	// Array-of-objects bracket shape is object structure,
	// not a plain array.
	entries = Analyze(hardURL("https://api.example.test/x?id[0][name]=a"))
	if _, ok := verdicts(entries)[VerdictObjectParam+" id"]; !ok {
		t.Fatalf("array-of-objects not object inventory: %+v", entries)
	}
}
