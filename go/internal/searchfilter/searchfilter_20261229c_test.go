package searchfilter

import (
	"net/url"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass (encoded JSON): LoopBack's JSON
// spelling carries the sort key inside the encoded filter
// object (filter={"order":"price DESC"}) — the endpoint
// inventoried, but the sort verdict the bracket spelling
// filter[order]=price already gets never fired.
func TestSearchfilter20261229cJSONFilterOrderSort(t *testing.T) {
	for _, filter := range []string{
		`{"order":"price DESC"}`,
		`{"sort":"price"}`,
		`{"where":{"status":"open"},"order":"price"}`,
	} {
		q := "filter=" + url.QueryEscape(filter)
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/products?"+q, 200),
		})
		seen := verdicts(entries)
		if !seen[VerdictEndpoint] || !seen[VerdictSort] {
			t.Errorf("filter %s entries=%+v, want endpoint+sort", filter, entries)
		}
	}
	// Positive control: the bracket spelling still flags.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?filter[order]=price", 200),
	})
	if seen := verdicts(entries); !seen[VerdictSort] {
		t.Fatalf("bracket control entries=%+v, want sort", entries)
	}
	// Benign controls: an encoded filter with no sort key,
	// and an order-adjacent key, are inventory only.
	for _, filter := range []string{`{"status":"open"}`, `{"orderly":"yes"}`} {
		q := "filter=" + url.QueryEscape(filter)
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/products?"+q, 200),
		})
		seen := verdicts(entries)
		if !seen[VerdictEndpoint] || seen[VerdictSort] {
			t.Errorf("filter %s entries=%+v, want endpoint without sort", filter, entries)
		}
	}
}
