package searchfilter

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: OData spells the search surface $-prefixed
// ($filter/$orderby/$search). None were recognised, so on
// a non-search-shaped path the whole surface was invisible:
// no endpoint inventory, no sort verdict, and a wildcard
// $search=* served without the loud verdict q=* gets.
func TestSearchfilter20261229ODataDollarParams(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?$search=*", 200),
	})
	seen := verdicts(entries)
	if !seen[VerdictEndpoint] || !seen[VerdictWildcard] {
		t.Fatalf("$search=* entries=%+v, want endpoint+wildcard", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?$orderby=price", 200),
	})
	seen = verdicts(entries)
	if !seen[VerdictEndpoint] || !seen[VerdictSort] {
		t.Fatalf("$orderby entries=%+v, want endpoint+sort", entries)
	}
	for _, e := range entries {
		if e.Verdict == VerdictSort && e.Param != "$orderby" {
			t.Fatalf("sort Param=%q, want $orderby", e.Param)
		}
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?$filter=status%20eq%20%27open%27", 200),
	})
	if seen = verdicts(entries); !seen[VerdictEndpoint] || len(entries) != 1 {
		t.Fatalf("$filter entries=%+v, want endpoint inventory only", entries)
	}

	// Benign controls: a real $search term is inventory,
	// not a wildcard; $select is projection, not search,
	// and stays quiet.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?$search=widget", 200),
	})
	if seen = verdicts(entries); !seen[VerdictEndpoint] || seen[VerdictWildcard] {
		t.Fatalf("$search=widget entries=%+v, want endpoint without wildcard", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?$select=name", 200),
	})
	if len(entries) != 0 {
		t.Fatalf("$select entries=%+v, want quiet", entries)
	}

	// Positive control: the plain spelling still flags.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?q=*", 200),
	})
	if seen = verdicts(entries); !seen[VerdictWildcard] {
		t.Fatalf("q=* entries=%+v, want wildcard", entries)
	}
}
