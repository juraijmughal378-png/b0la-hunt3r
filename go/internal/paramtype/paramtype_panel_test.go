package paramtype

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Panel review 2026-12-12 (Gemini): scalar+array is the
// additive one-or-many filter contract — quiet inventory,
// not a loud multi-type claim. Scalar+object stays loud.
func TestAdditivePairQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/search?tags=go"},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://api.example.test/search?tags[]=go&tags[]=api"},
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("additive pair loud: %+v", entries)
		}
	}
	by := verdicts(entries)
	if _, ok := by[VerdictArrayParam+" tags"]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestScalarObjectMultiTypeLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders?id=42"},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders?id[value]=42"},
	})
	by := verdicts(entries)
	if e, ok := by[VerdictMultiType+" id"]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

// JSON-in-query: a scalar parameter whose value is
// serialized JSON, alongside plain scalar sightings, is
// a multi-type juggling shape.
func TestEmbeddedJSONMultiType(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/search?filter=recent"},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://api.example.test/search?filter=%7B%22role%22%3A%22admin%22%7D"},
	})
	by := verdicts(entries)
	e, ok := by[VerdictMultiType+" filter"]
	if !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	found := false
	for _, f := range e.Families {
		if f == "embedded-json" {
			found = true
		}
	}
	if !found {
		t.Fatalf("families = %v", e.Families)
	}
}
