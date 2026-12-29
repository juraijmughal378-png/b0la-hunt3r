package searchfilter

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass (nested wrapper): LoopBack spells
// sorting inside the filter object (filter[order]=price DESC,
// filter.order=price) — the endpoint inventoried, but the
// sort verdict the plain order_by= spelling gets never fired.
func TestSearchfilter20261229bNestedFilterOrderSort(t *testing.T) {
	for _, q := range []string{
		"filter[order]=price%20DESC",
		"filter.order=price",
		"filter[sort]=price",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/products?"+q, 200),
		})
		seen := verdicts(entries)
		if !seen[VerdictEndpoint] || !seen[VerdictSort] {
			t.Errorf("?%s entries=%+v, want endpoint+sort", q, entries)
		}
	}
	// Positive control: the plain spelling still flags, and
	// names itself.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?order_by=price", 200),
	})
	if seen := verdicts(entries); !seen[VerdictSort] {
		t.Fatalf("order_by entries=%+v, want sort", entries)
	}
	// Benign controls: an ordinary nested filter key is
	// inventory only, however order-adjacent its name.
	for _, q := range []string{"filter[status]=open", "filter[orderly]=yes"} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/products?"+q, 200),
		})
		seen := verdicts(entries)
		if !seen[VerdictEndpoint] || seen[VerdictSort] {
			t.Errorf("?%s entries=%+v, want endpoint without sort", q, entries)
		}
	}
}
