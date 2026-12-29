package coverage

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Q2 2026-12-29: identity labels are truncated to a
// bounded display length, but two distinct identities
// sharing that prefix must not merge into one CoveredBy
// label — a two-identity row would read as the
// single-identity rows cross-identity replay relies on.
func TestQ2LongIdentityLabelsDoNotMerge(t *testing.T) {
	prefix := strings.Repeat("a", 300)
	ops := []models.Operation{{Method: "GET", Path: "/users", OperationID: "list"}}
	report := CoverageReport(ops, []models.Exchange{
		{IdentityLabel: prefix + "-alice", Method: "GET", URL: "https://api.example.test/users"},
		{IdentityLabel: prefix + "-bob", Method: "GET", URL: "https://api.example.test/users"},
	})
	if report[0].Hits != 2 {
		t.Fatalf("hits = %d, want 2", report[0].Hits)
	}
	if len(report[0].CoveredBy) != 2 {
		t.Fatalf("CoveredBy = %v, want two distinct labels", report[0].CoveredBy)
	}
	for _, label := range report[0].CoveredBy {
		if len([]rune(label)) > 256 {
			t.Fatalf("label length = %d runes, want bounded at 256", len([]rune(label)))
		}
	}
	// Positive control: the same long identity twice is
	// still one label, and a short label is unchanged.
	report = CoverageReport(ops, []models.Exchange{
		{IdentityLabel: prefix + "-alice", Method: "GET", URL: "https://api.example.test/users"},
		{IdentityLabel: prefix + "-alice", Method: "GET", URL: "https://api.example.test/users"},
		{IdentityLabel: "carol", Method: "GET", URL: "https://api.example.test/users"},
	})
	if len(report[0].CoveredBy) != 2 {
		t.Fatalf("CoveredBy = %v, want long identity once plus carol", report[0].CoveredBy)
	}
	found := false
	for _, label := range report[0].CoveredBy {
		if label == "carol" {
			found = true
		}
	}
	if !found {
		t.Fatalf("CoveredBy = %v, want carol unchanged", report[0].CoveredBy)
	}
}
