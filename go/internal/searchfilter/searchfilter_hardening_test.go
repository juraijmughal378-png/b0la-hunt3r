package searchfilter

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. Bugs found are encoded
// as failing tests and reported, not fixed here:
//   - method case splits entries (get vs GET), unlike
//     sibling inventories; note coverage2 currently pins
//     the split, so the fix must update that test too
//   - deep-filter Param keeps the first hit's key, not
//     the deepest hit's
//   - deepestFilter tie between equal-depth keys in one
//     request is map-order dependent (Param flips)
//   - a request that is both deep and many-keyed records
//     only depth (else-if), MaxFilters stays 0

func hardeningOnly(t *testing.T, entries []Entry, verdict string) Entry {
	t.Helper()
	for _, e := range entries {
		if e.Verdict == verdict {
			return e
		}
	}
	t.Fatalf("no %s entry in %+v", verdict, entries)
	return Entry{}
}

func TestHardeningStatusAndMethodBoundaries(t *testing.T) {
	for _, status := range []int{200, 201, 204, 299} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/search?q=x", status),
		})
		if len(entries) != 1 {
			t.Errorf("status %d: entries=%+v, want endpoint", status, entries)
		}
	}
	for _, status := range []int{-1, 0, 100, 199, 300, 301, 400, 401, 403, 404, 429, 500} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/search?q=*&filter[a][b][c]=1&sort=x", status),
		})
		if len(entries) != 0 {
			t.Errorf("status %d: entries=%+v, want none (only 2xx counts)", status, entries)
		}
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", ""} {
		entries := Analyze([]models.Exchange{
			ex("alice", method, "https://api.example.test/v1/search?q=*", 200),
		})
		if len(entries) != 0 {
			t.Errorf("method %q: entries=%+v, want none", method, entries)
		}
	}
}

func TestHardeningMethodCaseGroupsTogether(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "get", "https://api.example.test/v1/search?q=x", 200),
		ex("alice", "GET", "https://api.example.test/v1/search?q=y", 200),
		ex("alice", "Get", "https://api.example.test/v1/search?q=z", 200),
	})
	if len(entries) != 1 || entries[0].Method != "GET" || entries[0].Hits != 3 {
		t.Fatalf("entries=%+v, want one GET entry, 3 hits", entries)
	}
}

func TestHardeningSearchShapeVocabulary(t *testing.T) {
	for _, seg := range []string{"search", "query", "filter", "lookup", "find", "SEARCH", "product-search", "search_products", "%73earch"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/"+seg+"?x=1", 200),
		})
		if len(entries) != 1 {
			t.Errorf("segment %q: entries=%+v, want endpoint", seg, entries)
		}
	}
	for _, seg := range []string{"research", "searching", "finder", "queryable", "filters", "lookups"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/"+seg+"?x=1", 200),
		})
		if len(entries) != 0 {
			t.Errorf("segment %q: entries=%+v, want none", seg, entries)
		}
	}
	// Search word in query value/fragment/host never counts.
	for _, u := range []string{
		"https://api.example.test/v1/products?x=search",
		"https://api.example.test/v1/products#search",
		"https://search.example.test/v1/products",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200)}); len(entries) != 0 {
			t.Errorf("%s: entries=%+v, want none", u, entries)
		}
	}
	// Param-name shapes, case-insensitive.
	for _, q := range []string{"q=x", "Q=x", "search=x", "keyword=x", "term=x", "filter=x", "where=x", "sort=x", "order=x", "Filter[a]=x"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/products?"+q, 200),
		})
		if len(entries) == 0 {
			t.Errorf("?%s: no entries, want search-shaped", q)
		}
	}
}

func TestHardeningDeepFilterThresholds(t *testing.T) {
	cases := []struct {
		query string
		deep  bool
		depth int
	}{
		{"filter[a]=1", false, 0},
		{"filter[a][b]=1", false, 0},
		{"filter[a][b][c]=1", true, 3},
		{"filter[a][b][c][d][e]=1", true, 5},
		{"filters[a][b][c]=1", true, 3},
		{"where[a][b][c]=1", true, 3},
		{"FILTER[a][b][c]=1", true, 3},
		{"filter%5Ba%5D%5Bb%5D%5Bc%5D=1", true, 3},
		{"other[a][b][c][d]=1&q=x", false, 0},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/products?"+tc.query, 200),
		})
		seen := verdicts(entries)
		if seen[VerdictDeepFilter] != tc.deep {
			t.Errorf("?%s deep=%v, want %v (%+v)", tc.query, seen[VerdictDeepFilter], tc.deep, entries)
		}
		if tc.deep {
			if e := hardeningOnly(t, entries, VerdictDeepFilter); e.MaxDepth != tc.depth {
				t.Errorf("?%s MaxDepth=%d, want %d", tc.query, e.MaxDepth, tc.depth)
			}
		}
	}
	// Many-keys threshold exact: 4 quiet, 5 loud;
	// duplicate same key counts once; bases mix.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?filter[a]=1&filter[b]=2&filter[c]=3&filter[d]=4", 200),
	})
	if verdicts(entries)[VerdictDeepFilter] {
		t.Fatalf("4 keys flagged: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?filter[a]=1&filter[a]=2&filter[b]=3&where[c]=4&filters[d]=5&filter[e]=6", 200),
	})
	e := hardeningOnly(t, entries, VerdictDeepFilter)
	if e.MaxFilters != 5 {
		t.Fatalf("MaxFilters=%d, want 5 distinct (%+v)", e.MaxFilters, e)
	}
}

func TestHardeningDeepParamFollowsDeepest(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/search?filter[a][b][c]=1", 200),
		ex("alice", "GET", "https://api.example.test/v1/search?filter[x][y][z][w][v]=1", 200),
	})
	e := hardeningOnly(t, entries, VerdictDeepFilter)
	if e.MaxDepth != 5 || e.Param != "filter[x][y][z][w][v]" {
		t.Fatalf("deep entry=%+v, want Param of deepest hit", e)
	}
}

func TestHardeningDeepTieDeterministic(t *testing.T) {
	input := []models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/search?filter[a][b][c]=1&filter[x][y][z]=2&where[p][q][r]=3", 200),
	}
	first := Analyze(input)
	for i := 0; i < 100; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("tie Param flips: %+v vs %+v", got, first)
		}
	}
}

func TestHardeningDeepAndManyBothRecorded(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?filter[a][b][c]=1&filter[d]=2&filter[e]=3&filter[f]=4&filter[g]=5&filter[h]=6", 200),
	})
	e := hardeningOnly(t, entries, VerdictDeepFilter)
	if e.MaxDepth != 3 || e.MaxFilters != 6 {
		t.Fatalf("deep entry=%+v, want depth 3 and 6 filter keys both recorded", e)
	}
}

func TestHardeningSortAndWildcardShapes(t *testing.T) {
	for _, q := range []string{"sort=price", "sort_by=price", "sortby=price", "order_by=price", "orderby=price", "order=price", "SORT=price"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/products?"+q, 200),
		})
		if !verdicts(entries)[VerdictSort] {
			t.Errorf("?%s: no sort verdict (%+v)", q, entries)
		}
	}
	for _, q := range []string{"sorting=price", "orderly=price", "q=sort"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/search?"+q, 200),
		})
		if verdicts(entries)[VerdictSort] {
			t.Errorf("?%s: sort verdict, want none", q)
		}
	}
	for _, q := range []string{"q=*", "q=%25", "q=", "q=%20", "search=*", "keyword=%25", "term=", "q=widget&q=*"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/search?"+q, 200),
		})
		if !verdicts(entries)[VerdictWildcard] {
			t.Errorf("?%s: no wildcard verdict (%+v)", q, entries)
		}
	}
	for _, q := range []string{"q=**", "q=*widget", "q=wid*get", "q=%25widget", "q=a"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/search?"+q, 200),
		})
		if verdicts(entries)[VerdictWildcard] {
			t.Errorf("?%s: wildcard verdict, want none", q)
		}
	}
}

func TestHardeningValuesNeverRecordedAndTemplate(t *testing.T) {
	canary := "canary" + "secretvalue123"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://user:"+canary+"@api.example.test/v1/wallets/wallet-abcdef-123/search?q="+canary+"&sort="+canary+"#"+canary, 200),
		ex("bob", "GET", "https://api.example.test/v1/wallets/a1b2c3d4e5/search?q=x", 201),
		ex("bob", "GET", "https://api.example.test/v1/wallets/-123456/search?q=x", 200),
	})
	for _, e := range entries {
		if strings.Contains(fmt.Sprintf("%+v", e), canary) || strings.Contains(e.Detail(), canary) {
			t.Fatalf("canary recorded: %+v", e)
		}
		if strings.Contains(e.Template, "wallet-abcdef-123") || strings.Contains(e.Template, "a1b2c3d4e5") {
			t.Fatalf("opaque ID in template: %q", e.Template)
		}
	}
	ep := hardeningOnly(t, entries, VerdictEndpoint)
	if ep.Template != "/v1/wallets/{id}/search" || ep.Hits != 3 {
		t.Fatalf("endpoint=%+v, want aggregated /v1/wallets/{id}/search x3", ep)
	}
	if !reflect.DeepEqual(ep.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(ep.Statuses, []int{200, 201}) {
		t.Fatalf("identities/statuses=%v/%v", ep.Identities, ep.Statuses)
	}
}

func TestHardeningDeterministicImmutableEmpty(t *testing.T) {
	if out := Analyze(nil); out == nil || len(out) != 0 {
		t.Fatalf("nil input: %+v, want non-nil empty", out)
	}
	input := []models.Exchange{
		ex("bob", "GET", "https://api.example.test/v1/search?q=*&sort=price", 200),
		ex("alice", "GET", "https://api.example.test/v1/products?filter[a][b][c]=1", 201),
		ex("alice", "GET", "https://api.example.test/v1/search?q=x", 200),
	}
	snapshot := append([]models.Exchange{}, input...)
	first := Analyze(input)
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs: %+v vs %+v", i, got, first)
		}
	}
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reversed differs: %+v vs %+v", got, first)
	}
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatalf("input mutated")
	}
	if len(first) > 0 && len(first[0].Identities) > 0 {
		first[0].Identities[0] = "MUTATED"
		if again := Analyze(input); again[0].Identities[0] == "MUTATED" {
			t.Fatalf("returned slice aliases internal state")
		}
	}
}

func TestHardeningVolume(t *testing.T) {
	exchanges := make([]models.Exchange, 0, 2000)
	for i := 0; i < 2000; i++ {
		exchanges = append(exchanges,
			ex("alice", "GET", fmt.Sprintf("https://api.example.test/v1/search?q=item%d", i), 200))
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || entries[0].Hits != 2000 {
		t.Fatalf("entries=%+v, want one endpoint x2000", entries)
	}
}
