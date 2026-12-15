package pageable

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. Passing tests pin the
// documented contract; failing tests encode real bugs
// found by this wave (reported to the parent, not fixed
// here):
//
//  1. Method case is not normalised in entries: "get"
//     and "GET" split into two entries even though the
//     GET gate itself is case-insensitive.
//  2. Param attribution: the first hit's parameter name
//     is kept even when a later hit's different parameter
//     supplies the maximum; equal maxima under two
//     parameter names pick a name by map iteration, so
//     identical input yields different Param/Detail.
//  3. CamelCase / differently-cased pagination
//     parameter names (pageSize, perPage, maxResults,
//     Limit) are not recognised at all.
//  4. Cursor pagination parameters (cursor/after/before)
//     do not count as paging, so a cursor-paged list is
//     flagged unpaged — the very shape the package doc
//     recommends as the fix.
//  5. A page-size value overflowing int
//     (limit=99999999999999999999) is silently ignored
//     instead of counting as a huge served page.
//  6. One request carrying both a deep offset and a
//     deep page records only the offset (else-if).

func hardeningList(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = fmt.Sprintf(`{"id":%d}`, i+1)
	}
	return "[" + strings.Join(items, ",") + "]"
}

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

func TestHardeningStatusBoundaries(t *testing.T) {
	for _, status := range []int{-1, 0, 100, 199, 300, 301, 400, 401, 403, 404, 429, 500} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/orders?limit=5000&offset=20000", status, hardeningList(11)),
		})
		if len(entries) != 0 {
			t.Errorf("status %d: entries=%+v, want none (only 2xx served counts)", status, entries)
		}
	}
	for _, status := range []int{200, 201, 204, 299} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/orders?limit=5000", status, `[]`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictLargePage {
			t.Errorf("status %d: entries=%+v, want large page", status, entries)
		}
	}
}

func TestHardeningThresholdBoundaries(t *testing.T) {
	quiet := []string{
		"https://api.example.test/v1/orders?limit=999",
		"https://api.example.test/v1/orders?offset=9999",
		"https://api.example.test/v1/orders?page=99",
		"https://api.example.test/v1/orders?skip=9999&page_number=99",
	}
	for _, u := range quiet {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200, `[]`)}); len(entries) != 0 {
			t.Errorf("%s: entries=%+v, want none below threshold", u, entries)
		}
	}
	loud := []struct{ url, verdict string }{
		{"https://api.example.test/v1/orders?limit=1000", VerdictLargePage},
		{"https://api.example.test/v1/orders?take=1000", VerdictLargePage},
		{"https://api.example.test/v1/orders?top=1000", VerdictLargePage},
		{"https://api.example.test/v1/orders?offset=10000", VerdictDeepOffset},
		{"https://api.example.test/v1/orders?skip=10000", VerdictDeepOffset},
		{"https://api.example.test/v1/orders?page=100", VerdictDeepOffset},
		{"https://api.example.test/v1/orders?pagenumber=100", VerdictDeepOffset},
	}
	for _, c := range loud {
		entries := Analyze([]models.Exchange{ex("alice", "GET", c.url, 200, `[]`)})
		if len(entries) != 1 || entries[0].Verdict != c.verdict {
			t.Errorf("%s: entries=%+v, want %s", c.url, entries, c.verdict)
		}
	}
	// List/body thresholds are exact too.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders", 200, hardeningList(9)),
	}); len(entries) != 0 {
		t.Errorf("9 items: entries=%+v, want none", entries)
	}
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders", 200, hardeningList(10)),
	}), VerdictListUnpaged)
	if e.MaxListItems != 10 {
		t.Errorf("10 items: MaxListItems=%d", e.MaxListItems)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/report", 200, strings.Repeat("x", 99999)),
	}); len(entries) != 0 {
		t.Errorf("99999 bytes: entries=%+v, want none", entries)
	}
}

func TestHardeningAllPageSizeParamNames(t *testing.T) {
	for _, name := range []string{
		"limit", "page_size", "pagesize", "per_page", "perpage",
		"size", "count", "max_results", "maxresults", "take", "top",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/orders?"+name+"=5000", 200, `[]`),
		})
		if len(entries) != 1 || entries[0].Param != name || entries[0].MaxPageSize != 5000 {
			t.Errorf("param %s: entries=%+v", name, entries)
		}
	}
	// Near-miss names are not pagination parameters, and
	// with a small body nothing else flags either.
	for _, name := range []string{"limits", "page-size", "perPageCount", "max", "n", "results"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/orders?"+name+"=5000", 200, `[]`),
		})
		if len(entries) != 0 {
			t.Errorf("near-miss param %s: entries=%+v, want none", name, entries)
		}
	}
}

func TestHardeningParamValueShapes(t *testing.T) {
	// Largest of several parameters/values wins; leading
	// zeros and surrounding space parse; percent-encoded
	// parameter names decode.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=10&size=3000&limit=2000", 200, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/items?%6cimit=05000", 200, `[]`),
	})
	if e := hardeningOnly(t, entries, VerdictLargePage); e.MaxPageSize != 5000 {
		t.Fatalf("entries=%+v", entries)
	}
	// Unparseable, negative, float and empty values are
	// ignored, never echoed.
	for _, raw := range []string{"abc", "-5000", "5000.0", "", "5_000", "0x1388"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/orders?limit="+raw, 200, `[]`),
		})
		if len(entries) != 0 {
			t.Errorf("limit=%q: entries=%+v, want none", raw, entries)
		}
	}
	// A small valid page size is paging: no unpaged
	// verdicts even for a big list body.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=25", 200, hardeningList(50)),
	})
	if len(entries) != 0 {
		t.Errorf("paged list: entries=%+v, want none", entries)
	}
}

func TestHardeningTemplateHygiene(t *testing.T) {
	secret := "canarysecretvalue123"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://user:"+secret+"@api.example.test/v1/wallets/wallet-abcdef-123/orders?limit=5000&token="+secret+"#"+secret, 200, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/wallets/a1b2c3d4e5/orders?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/wallets/-123456/orders?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/reset/0123456789abcdef0123456789abcdef?limit=5000", 200, `[]`),
	})
	rendered := fmt.Sprintf("%+v", entries)
	for _, e := range entries {
		rendered += e.Detail()
	}
	if strings.Contains(rendered, secret) || strings.Contains(rendered, "wallet-abcdef-123") ||
		strings.Contains(rendered, "a1b2c3d4e5") || strings.Contains(rendered, "-123456") ||
		strings.Contains(rendered, "0123456789abcdef0123456789abcdef") {
		t.Fatalf("identifier/secret value in report: %s", rendered)
	}
	// The three wallet IDs aggregate onto one template.
	wallets := 0
	for _, e := range entries {
		if e.Template == "/v1/wallets/{id}/orders" {
			wallets++
			if e.Hits != 3 {
				t.Errorf("wallet entry hits=%d, want 3 aggregated", e.Hits)
			}
		}
	}
	if wallets != 1 {
		t.Fatalf("entries=%+v, want one aggregated wallet template", entries)
	}
}

func TestHardeningAggregationDeterministic(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "GET", "https://api.example.test/v1/orders?limit=2000", 201, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=5000", 200, `[]`),
		ex("bob", "GET", "https://api.example.test/v1/orders?limit=3000", 200, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/items?offset=20000", 200, `[]`),
	}
	baseline := Analyze(input)
	if len(baseline) != 2 {
		t.Fatalf("entries=%+v", baseline)
	}
	e := hardeningOnly(t, baseline, VerdictLargePage)
	if e.Hits != 3 || e.MaxPageSize != 5000 ||
		!reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 201}) {
		t.Fatalf("aggregated entry=%+v", e)
	}
	snapshot := fmt.Sprintf("%+v", input)
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, baseline) {
			t.Fatalf("run %d differs: %+v vs %+v", i, got, baseline)
		}
	}
	reversed := []models.Exchange{input[3], input[2], input[1], input[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("reversed input differs: %+v vs %+v", got, baseline)
	}
	if fmt.Sprintf("%+v", input) != snapshot {
		t.Fatal("input mutated")
	}
	baseline[0].Identities[0] = "mutated"
	if got := Analyze(input); got[0].Identities[0] == "mutated" {
		t.Fatal("returned entry aliases internal state")
	}
	if out := Analyze(nil); out == nil || len(out) != 0 {
		t.Fatalf("nil input: %+v, want non-nil empty", out)
	}
}

func TestHardeningUnpagedShapes(t *testing.T) {
	// Wrapped list: largest top-level array field wins;
	// nested-only arrays do not count (documented).
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders", 200,
			`{"total":42,"items":`+hardeningList(12)+`,"tags":["a","b"]}`),
	}), VerdictListUnpaged)
	if e.MaxListItems != 12 {
		t.Fatalf("wrapped list MaxListItems=%d, want 12", e.MaxListItems)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders", 200,
			`{"data":{"items":`+hardeningList(12)+`}}`),
	}); len(entries) != 0 {
		t.Fatalf("nested-only list: entries=%+v (documented top-level only)", entries)
	}
	// Both unpaged verdicts can fire on one exchange.
	big := `{"items":` + hardeningList(10) + `,"pad":"` + strings.Repeat("x", 100000) + `"}`
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders", 200, big),
	})
	if len(entries) != 2 {
		t.Fatalf("big list body: entries=%+v, want list+body verdicts", entries)
	}
	// Body values never recorded.
	canary := "canarysecretvalue123"
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders", 200,
			`[{"note":"`+canary+`"},`+strings.TrimPrefix(hardeningList(10), "[")+``),
	})
	if strings.Contains(fmt.Sprintf("%+v", entries), canary) {
		t.Fatalf("body value in report: %+v", entries)
	}
}

// --- Bug tests: encode the documented contract, fail
// until fixed. ---

func TestHardeningMethodCaseGroupsTogether(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "get", "https://api.example.test/v1/orders?limit=2000", 200, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=3000", 200, `[]`),
		ex("alice", "Get", "https://api.example.test/v1/orders?limit=4000", 200, `[]`),
	})
	if len(entries) != 1 || entries[0].Method != "GET" || entries[0].Hits != 3 {
		t.Fatalf("method case split: %+v, want one GET entry with 3 hits", entries)
	}
}

func TestHardeningParamAttributionFollowsMaximum(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=1000", 200, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/orders?per_page=5000", 200, `[]`),
	})
	e := hardeningOnly(t, entries, VerdictLargePage)
	if e.MaxPageSize != 5000 || e.Param != "per_page" {
		t.Fatalf("param attribution=%+v, want per_page supplied the 5000 maximum", e)
	}
	if !strings.Contains(e.Detail(), "per_page") {
		t.Fatalf("detail names wrong param: %s", e.Detail())
	}
}

func TestHardeningParamTieDeterministic(t *testing.T) {
	input := []models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=5000&size=5000&count=5000", 200, `[]`),
	}
	first := Analyze(input)
	for i := 0; i < 100; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("tie param flips across runs: %+v vs %+v", got, first)
		}
	}
}

func TestHardeningCamelCaseParamNames(t *testing.T) {
	for _, name := range []string{"pageSize", "perPage", "maxResults", "pageNumber", "Limit", "LIMIT", "Offset", "Page"} {
		value := "5000"
		if name == "Offset" {
			value = "20000"
		}
		if name == "pageNumber" || name == "Page" {
			value = "150"
		}
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/orders?"+name+"="+value, 200, `[]`),
		})
		if len(entries) != 1 {
			t.Errorf("param %s=%s: entries=%+v, want one pagination verdict", name, value, entries)
		}
	}
}

func TestHardeningCursorPagingNotUnpaged(t *testing.T) {
	for _, q := range []string{"cursor=abc123", "after=abc123", "before=abc123", "next_cursor=abc123"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/orders?"+q, 200, hardeningList(11)),
		})
		if len(entries) != 0 {
			t.Errorf("cursor-paged ?%s flagged unpaged: %+v", q, entries)
		}
	}
}

func TestHardeningOverflowPageSize(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=99999999999999999999", 200, `[]`),
	})
	e := hardeningOnly(t, entries, VerdictLargePage)
	if e.MaxPageSize < largePageSize {
		t.Fatalf("overflow limit entry=%+v, want huge page recorded", e)
	}
}

func TestHardeningDeepOffsetAndPageSameRequest(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?offset=20000&page=150", 200, `[]`),
	})
	e := hardeningOnly(t, entries, VerdictDeepOffset)
	if e.MaxOffset != 20000 || e.MaxPage != 150 {
		t.Fatalf("same-request deep offset+page=%+v, want both recorded", e)
	}
}
