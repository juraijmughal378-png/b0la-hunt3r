package deserial

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func q2Entries(url, body string) []Entry {
	return Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", URL: url,
		Status: 200, RequestBody: body,
	}})
}

// Q2 2026-12-29: a secret-shaped host label printed
// verbatim in the endpoint template, though secret
// path segments, identities and methods all redact.
func TestQ2SecretHostLabelRedacted(t *testing.T) {
	secret := "sk-" + "abcdefghijklmnopqrstuvwx"
	entries := q2Entries("https://"+secret+".example.test/import", `O:8:"stdClass":0:{}`)
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want one", entries)
	}
	if strings.Contains(entries[0].Endpoint, secret) ||
		strings.Contains(entries[0].Detail(), secret) {
		t.Errorf("secret host leaked: %q", entries[0].Endpoint)
	}
	if !strings.Contains(entries[0].Endpoint, ".example.test/import") {
		t.Errorf("endpoint = %q, want host suffix and path kept", entries[0].Endpoint)
	}
	// Positive control: ordinary host unchanged.
	entries = q2Entries("https://api.example.test/import", `O:8:"stdClass":0:{}`)
	if len(entries) != 1 || entries[0].Endpoint != "https://api.example.test/import" {
		t.Errorf("control entries = %+v", entries)
	}
}

// Q2 2026-12-29: a PHP object fragment whose declared
// property count contradicts its block (count 1, empty
// block; count 0, unclosed block with a later unrelated
// brace) is rejected by unserialize and must not
// inventory as a served marker.
func TestQ2PHPObjectCountMustMatchBlock(t *testing.T) {
	for name, body := range map[string]string{
		"count 1 empty block": `O:8:"stdClass":1:{}`,
		"count 0 unclosed":    `{"x":"O:8:\"stdClass\":0:{","y":{}}`,
		"count 2 one prop":    `O:8:"stdClass":2:{s:1:"x";i:1;}`,
	} {
		if entries := q2Entries("https://app.test/import", body); len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none", name, entries)
		}
	}
	for name, body := range map[string]string{
		"count 0":       `O:8:"stdClass":0:{}`,
		"count 1":       `O:8:"stdClass":1:{s:1:"x";i:1;}`,
		"count 2":       `O:8:"stdClass":2:{s:1:"x";i:1;s:1:"y";i:2;}`,
		"serializable":  `C:11:"ArrayObject":0:{}`,
		"nested in arr": `a:1:{i:0;O:8:"stdClass":0:{}}`,
	} {
		entries := q2Entries("https://app.test/import", body)
		if len(entries) != 1 || entries[0].Marker != MarkerPHPSerializedObject {
			t.Errorf("%s: entries = %+v, want php marker", name, entries)
		}
	}
}

// Q2 2026-12-29: a hand-built entry whose hit count
// contradicts its statuses (0 hits, a 200 status) must
// not assert the marker was served.
func TestQ2DetailHitsContradictingStatuses(t *testing.T) {
	e := Entry{Method: "POST", Endpoint: "/import",
		Verdict: VerdictDeserializationMarkerServed, Marker: MarkerJavaSerialized,
		Identities: []string{"alice"}, Hits: 0, Statuses: []int{200}}
	if strings.Contains(e.Detail(), "was served 2xx") {
		t.Errorf("detail asserts served on 0 hits: %s", e.Detail())
	}
	// Positive control: consistent entry still asserts.
	e.Hits = 1
	if !strings.Contains(e.Detail(), "was served 2xx") {
		t.Errorf("positive control lost: %s", e.Detail())
	}
}
