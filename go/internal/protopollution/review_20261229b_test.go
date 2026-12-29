package protopollution

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass, duplicate keys: jsonx collapses
// duplicate object keys last-wins, so a pollution key in
// the shadowed first branch vanished from the inventory
// even though the recording carried it and a first-wins
// parser would merge exactly that branch.
func TestReview29bDuplicateKeysShadowedBranch(t *testing.T) {
	for body, want := range map[string]string{
		`{"a":{"__proto__":{"x":1}},"a":{}}`:                     KeyProto,
		`{"constructor":{"prototype":{"x":1}},"constructor":{}}`: KeyConstructorPrototype,
		`{"a":{"prototype":1},"a":{}}`:                           KeyPrototype,
	} {
		entries := Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "POST", URL: "https://app.example/merge",
			Status: 200, RequestBody: body}})
		if len(entries) != 1 || entries[0].Key != want {
			t.Errorf("duplicate-shadowed %s: %+v, want key %s", body, entries, want)
		}
	}
	// Positive controls: benign duplicates and a pollution
	// word in a shadowed value stay quiet; the unshadowed
	// spelling still inventories.
	for _, body := range []string{
		`{"a":{"note":"__proto__"},"a":{}}`,
		`{"a":1,"a":2}`,
	} {
		if entries := Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "POST", URL: "https://app.example/merge",
			Status: 200, RequestBody: body}}); len(entries) != 0 {
			t.Errorf("benign duplicate %s invented: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice",
		Method: "POST", URL: "https://app.example/merge", Status: 200,
		RequestBody: `{"__proto__":{"x":1}}`}})
	if len(entries) != 1 || entries[0].Key != KeyProto {
		t.Errorf("plain proto control: %+v", entries)
	}
}
