package apicost

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave13Ex(url, req, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "POST", URL: url,
		Status: 200, RequestBody: req, ResponseBody: resp}
}

func wave13Kinds(entries []Entry) map[string]int64 {
	out := map[string]int64{}
	for _, e := range entries {
		out[e.Kind] = e.MaxObserved
	}
	return out
}

// Raw GraphQL bodies (application/graphql) carry the
// query text itself, keyword and shorthand spellings.
func TestWave13RawGraphQLBody(t *testing.T) {
	deep := strings.Repeat("a{", 12) + strings.Repeat("}", 12)
	for _, body := range []string{
		"query { " + deep + " }",
		"mutation { " + deep + " }",
		"{ " + deep + " }",
		"query Foo($v: Int) { " + deep + " }",
	} {
		entries := Analyze([]models.Exchange{
			wave13Ex("https://lab/graphql", body, "{}")})
		if wave13Kinds(entries)[KindGraphQLDepth] < GraphQLDepthThreshold {
			t.Fatalf("raw GraphQL depth missed: %.30q %+v", body, entries)
		}
	}
	// A form field and a JSON envelope are not raw text:
	// each is read once, through its own route.
	entries := Analyze([]models.Exchange{
		wave13Ex("https://lab/graphql", "query=%7Buser%7D", "{}")})
	if len(entries) != 0 {
		t.Fatalf("shallow form query flagged: %+v", entries)
	}
}

// Depth and aliases judge what executes: unused
// fragments and literal-skipped selections cost nothing,
// spreads expand in place (depth sums, aliases count per
// spread), and cyclic fragments terminate.
func TestWave13ExecutedGraphQL(t *testing.T) {
	deep := strings.Repeat("a{", 12) + strings.Repeat("}", 12)
	inert := []string{
		`{"query":"query{user} fragment F on T {` + deep + `}"}`,
		`{"query":"query{ x @skip(if:true) {` + deep + `} }"}`,
		`{"query":"query{ x @include(if:false) {` + deep + `} }"}`,
		`{"query":"query{ ...F @skip(if:true) } fragment F on T {` + deep + `}"}`,
		`{"query":"query{ ... on T @skip(if:true) {` + deep + `} }"}`,
		`{"query":"query{ a: b @skip(if:true) {` + deep + `} }"}`,
	}
	for _, body := range inert {
		if entries := Analyze([]models.Exchange{
			wave13Ex("https://lab/graphql", body, "{}")}); len(entries) != 0 {
			t.Fatalf("non-executed GraphQL flagged: %.50q %+v", body, entries)
		}
	}
	spreadDepth := `{"query":"query{a{b{c{...F}}}} fragment F on T {d{e{f{g{h{i{j{k{l}}}}}}}}}"}`
	entries := Analyze([]models.Exchange{
		wave13Ex("https://lab/graphql", spreadDepth, "{}")})
	if got := wave13Kinds(entries)[KindGraphQLDepth]; got != 12 {
		t.Fatalf("spread depth = %d, want 12: %+v", got, entries)
	}
	spreadAliases := `{"query":"query{...F ...F ...F} fragment F on T {` +
		strings.Repeat("a:b ", 10) + `}"}`
	entries = Analyze([]models.Exchange{
		wave13Ex("https://lab/graphql", spreadAliases, "{}")})
	if got := wave13Kinds(entries)[KindGraphQLAliases]; got != 30 {
		t.Fatalf("spread aliases = %d, want 30: %+v", got, entries)
	}
	// Inline fragment before a real spread must not stop
	// expansion of the spread after it.
	mixed := `{"query":"query{ ... on T { x } ...F ...F ...F } fragment F on T {` +
		strings.Repeat("a:b ", 10) + `}"}`
	entries = Analyze([]models.Exchange{
		wave13Ex("https://lab/graphql", mixed, "{}")})
	if wave13Kinds(entries)[KindGraphQLAliases] != 30 {
		t.Fatalf("spread after inline fragment missed: %+v", entries)
	}
	// Cyclic fragments (rejected by a server) terminate.
	cyclic := `{"query":"query{...A} fragment A on T { x ...B } fragment B on T { y ...A }"}`
	_ = Analyze([]models.Exchange{wave13Ex("https://lab/graphql", cyclic, "{}")})
}

// limit=0 / negative sizes nothing and must not suppress
// the unpaginated-list verdict; page/offset 0 is a real
// first page, a negative page is ignored.
func TestWave13MeaninglessPagination(t *testing.T) {
	big := "[" + strings.Repeat("1,", 150) + "1]"
	for _, url := range []string{
		"https://lab/api/items?limit=0",
		"https://lab/api/items?limit=-5",
		"https://lab/api/items?page=-1",
		"https://lab/api/items?offset=-100",
	} {
		entries := Analyze([]models.Exchange{wave13Ex(url, "", big)})
		if wave13Kinds(entries)[KindUnpaginatedList] != 151 {
			t.Fatalf("%s suppressed unpaginated list: %+v", url, entries)
		}
	}
	for _, url := range []string{
		"https://lab/api/items?limit=10",
		"https://lab/api/items?page=0",
		"https://lab/api/items?offset=0",
	} {
		entries := Analyze([]models.Exchange{wave13Ex(url, "", big)})
		if _, ok := wave13Kinds(entries)[KindUnpaginatedList]; ok {
			t.Fatalf("%s paginated list flagged: %+v", url, entries)
		}
	}
}

// A JSON array-valued limit sizes a page like the scalar
// spelling; a conventional-field list whitelist stays
// pinned (an arbitrary key is not a list field).
func TestWave13ArrayLimitAndListWhitelist(t *testing.T) {
	for _, body := range []string{`{"limit":[5000]}`, `{"limit":["5000"]}`,
		`{"page":{"limit":[10,5000]}}`} {
		entries := Analyze([]models.Exchange{
			wave13Ex("https://lab/api/items", body, "{}")})
		if wave13Kinds(entries)[KindPaginationLimit] != 5000 {
			t.Fatalf("array limit missed: %s %+v", body, entries)
		}
	}
	big := "[" + strings.Repeat("1,", 150) + "1]"
	entries := Analyze([]models.Exchange{
		wave13Ex("https://lab/api/items", "", `{"users":`+big+`}`)})
	if len(entries) != 0 {
		t.Fatalf("non-conventional list field flagged: %+v", entries)
	}
}
