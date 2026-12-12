package apicost

import (
	"strconv"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the branches the main suite does
// not reach: every Detail verdict, GraphQL noise
// stripping, batch/param query extraction, list-length
// shapes, count parsing and endpoint templates.

func TestDetailCoversEveryVerdict(t *testing.T) {
	cases := []struct {
		entry Entry
		want  []string
	}{
		{Entry{Method: "GET", Endpoint: "https://h.test/api/a", Verdict: VerdictLargePageServed, Param: "limit", MaxObserved: 5000, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}},
			[]string{"page of up to 5000", `parameter "limit"`, "cap page size"}},
		{Entry{Method: "GET", Endpoint: "https://h.test/api/b", Verdict: VerdictUnpaginatedListServed, MaxObserved: 150, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}},
			[]string{"list of up to 150", "no pagination parameter"}},
		{Entry{Method: "POST", Endpoint: "https://h.test/graphql", Verdict: VerdictExpensiveGraphQLServe, Kind: KindGraphQLDepth, MaxObserved: 12, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}},
			[]string{"brace depth up to 12"}},
		{Entry{Method: "POST", Endpoint: "https://h.test/graphql", Verdict: VerdictExpensiveGraphQLServe, Kind: KindGraphQLAliases, MaxObserved: 25, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}},
			[]string{"alias count up to 25"}},
		{Entry{Method: "GET", Endpoint: "https://h.test/api/c", Verdict: VerdictLargeResponseServed, MaxObserved: 2000000, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}},
			[]string{"response body of up to 2000000 bytes"}},
		{Entry{Method: "GET", Endpoint: "https://h.test/api/d", Verdict: VerdictRepeatedExpensive, MaxObserved: 7, Hits: 7, Identities: []string{"alice"}, Statuses: []int{200}},
			[]string{"byte-identically up to 7 times"}},
		{Entry{Method: "GET", Endpoint: "https://h.test/api/e", Verdict: VerdictRefused, Kind: "page", MaxObserved: 99999, Hits: 1, Identities: []string{"alice"}, Statuses: []int{400}},
			[]string{"every recorded attempt was refused 4xx"}},
		{Entry{Method: "GET", Endpoint: "https://h.test/api/f", Verdict: VerdictInconclusive, Kind: "page", MaxObserved: 99999, Hits: 1, Identities: []string{"alice"}, Statuses: []int{500}},
			[]string{"cannot be judged from the recording alone"}},
	}
	for _, tc := range cases {
		d := tc.entry.Detail()
		for _, want := range tc.want {
			if !strings.Contains(d, want) {
				t.Fatalf("verdict %s detail missing %q: %s", tc.entry.Verdict, want, d)
			}
		}
	}
}

func TestStripGraphQLNoiseShapes(t *testing.T) {
	// Block string: braces inside do not count. The
	// query opens one level, the block string hides
	// three braces, then one more level opens: max 2.
	if got := braceDepth(`query { a """{ { { """ { b } }`); got != 2 {
		t.Fatalf("block string depth=%d want 2", got)
	}
	// Unterminated block string: returns what was built.
	if got := stripGraphQLNoise(`query { a """unterminated`); !strings.Contains(got, "query") {
		t.Fatalf("unterminated block string lost prefix: %q", got)
	}
	// Escaped quote inside a string literal.
	if got := braceDepth(`query { a(arg: "x\"y { {") { b } }`); got != 2 {
		t.Fatalf("escaped quote depth=%d want 2", got)
	}
	// Comment to end of line.
	if got := braceDepth("query { a # { { {\n { b } }"); got != 2 {
		t.Fatalf("comment depth=%d want 2", got)
	}
	// Aliases inside strings do not count.
	if got := aliasCount(`query { a(arg: "x: y") { id } }`); got != 0 {
		t.Fatalf("string alias count=%d want 0", got)
	}
}

func TestGraphQLQueriesBatchAndParam(t *testing.T) {
	exchanges := []struct {
		ex   string
		want int
	}{
		{`[{"query": "query { a }"}, {"query": "query { b }"}]`, 2},
		{`{"query": "query { a }"}`, 1},
		{`{"extensions":{"persistedQuery":{"sha256Hash":"abc"}}}`, 0},
		{`not json at all`, 0},
		{``, 0},
	}
	for _, tc := range exchanges {
		got := graphqlQueries(ex("alice", "POST", "http://h.test/graphql", 200, tc.ex, `{}`))
		if len(got) != tc.want {
			t.Fatalf("body %q: queries=%d want %d", tc.ex, len(got), tc.want)
		}
	}
	// ?query= parameter is also observable.
	got := graphqlQueries(ex("alice", "GET", "http://h.test/graphql?query=query+%7B+a+%7D", 200, ``, `{}`))
	if len(got) != 1 || !strings.Contains(got[0], "query") {
		t.Fatalf("param query=%v", got)
	}
}

func TestListLengthShapes(t *testing.T) {
	cases := []struct {
		body string
		want int
		ok   bool
	}{
		{`[1,2,3]`, 3, true},
		{`{"items": [1,2], "total": 2}`, 2, true},
		{`{"meta": {"count": 5}}`, 0, false},
		{`{"data": "not a list"}`, 0, false},
		{`42`, 0, false},
		{``, 0, false},
		{`{invalid json`, 0, false},
		{`{"items": [], "results": [1]}`, 1, true},
	}
	for _, tc := range cases {
		n, _, ok := listLength(tc.body)
		if n != tc.want || ok != tc.ok {
			t.Fatalf("body %q: (%d,%v) want (%d,%v)", tc.body, n, ok, tc.want, tc.ok)
		}
	}
}

func TestParseCountShapes(t *testing.T) {
	cases := []struct {
		value string
		want  int64
		ok    bool
	}{
		{"1000", 1000, true},
		{"1000.0", 1000, true},
		{" 42 ", 42, true},
		{"1e30", 9223372036854775807, true},
		{"-1e30", -9223372036854775808, true},
		{"NaN", 0, false},
		{"abc", 0, false},
		{"", 0, false},
		{"-5", -5, true},
	}
	for _, tc := range cases {
		n, ok := parseCount(tc.value)
		if n != tc.want || ok != tc.ok {
			t.Fatalf("value %q: (%d,%v) want (%d,%v)", tc.value, n, ok, tc.want, tc.ok)
		}
	}
}

func TestCollectJSONParamsNested(t *testing.T) {
	parsed, err := jsonx.Parse([]byte(`{"page": {"limit": 100}, "tags": ["a"], "nested": [{"size": 5}], "name": "x"}`))
	if err != nil {
		t.Fatal(err)
	}
	var out []param
	collectJSONParams(parsed, 0, &out)
	names := map[string]bool{}
	for _, p := range out {
		names[p.name] = true
	}
	for _, want := range []string{"limit", "size", "name"} {
		if !names[want] {
			t.Fatalf("missing param %q in %v", want, out)
		}
	}
	// Form-encoded bodies yield params too.
	got := requestParams(ex("alice", "GET", "http://h.test/api/a", 200, `limit=100&offset=0`, `{}`))
	if len(got) == 0 {
		t.Fatalf("form params missed")
	}
}

func TestEndpointTemplateShapes(t *testing.T) {
	if got := endpointTemplate("http://h.test/api/users/550e8400-e29b-41d4-a716-446655440000/profile"); got != "http://h.test/api/users/{id}/profile" {
		t.Fatalf("uuid template=%q", got)
	}
	if got := endpointTemplate("://bad"); got != "/" {
		t.Fatalf("unparseable template=%q", got)
	}
	if got := endpointTemplate("/api/items/42"); got != "/api/items/{id}" {
		t.Fatalf("hostless template=%q", got)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were the sort's kind and param
// tiebreaks, onlyRefused's empty list, observe's
// large-response-on-error path, collectJSONParams'
// 64-level depth bound, and listLength's scalar
// fallback.
func TestSortKindAndParamTiebreaks(t *testing.T) {
	// One query that is both deep (≥10) and heavily
	// aliased (≥20): two observations, same verdict,
	// different kinds — the kind tiebreak orders them.
	deep := "query { a0: user { a1: user { a2: user { a3: user { a4: user { a5: user { a6: user { a7: user { a8: user { a9: user { a10: user { b0: id b1: id b2: id b3: id b4: id b5: id b6: id b7: id b8: id b9: id } } } } } } } } } } }"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			`{"query":`+strconv.Quote(deep)+`}`, `{"data":{}}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2 (depth + aliases)", len(entries))
	}
	if entries[0].Kind != KindGraphQLAliases || entries[1].Kind != KindGraphQLDepth {
		t.Fatalf("kind order = %s, %s", entries[0].Kind, entries[1].Kind)
	}
	// Two pagination params on one endpoint: same
	// verdict and kind — the param tiebreak orders
	// them alphabetically.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api/items?limit=1000&per_page=1000", 200, "", `{}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2 (limit + per_page)", len(entries))
	}
	if entries[0].Param != "limit" || entries[1].Param != "per_page" {
		t.Fatalf("param order = %s, %s", entries[0].Param, entries[1].Param)
	}
}

func TestOnlyRefusedEmpty(t *testing.T) {
	if onlyRefused(nil) {
		t.Fatalf("empty statuses must not be refused-only")
	}
	if !onlyRefused([]int{400, 404}) {
		t.Fatalf("all-4xx must be refused-only")
	}
}

func TestLargeResponseOnError(t *testing.T) {
	big := strings.Repeat("x", LargeResponseThreshold)
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api/big", 404, "", big),
	})
	if len(entries) != 1 || entries[0].Kind != KindLargeResponse {
		t.Fatalf("entries = %+v, want one large-response", entries)
	}
	// Unserved (404): the cost was refused, not served.
	if entries[0].Verdict != VerdictRefused {
		t.Fatalf("verdict = %s", entries[0].Verdict)
	}
}

func TestCollectJSONParamsDepthBound(t *testing.T) {
	// A limit nested 66 levels deep is past the
	// 64-level bound: never collected, no finding.
	deep := `{"limit": 1000}`
	for i := 0; i < 66; i++ {
		deep = `{"a":` + deep + `}`
	}
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api/deep", 200, deep, `{}`),
	}); len(got) != 0 {
		t.Fatalf("deep limit = %+v, want no finding", got)
	}
	// The same limit shallow is collected.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api/shallow", 200, `{"limit": 1000}`, `{}`),
	}); len(got) != 1 {
		t.Fatalf("shallow limit = %+v, want one finding", got)
	}
}

func TestListLengthScalar(t *testing.T) {
	if n, field, ok := listLength("42"); ok || n != 0 || field != "" {
		t.Fatalf("scalar = (%d, %q, %v)", n, field, ok)
	}
	if _, _, ok := listLength("true"); ok {
		t.Fatalf("boolean must not be a list")
	}
	if _, _, ok := listLength(`{"items": "not an array"}`); ok {
		t.Fatalf("non-array field must not be a list")
	}
}

// listLength edges: scalar JSON, malformed JSON, empty
// list fields (2026-12-12 extra hardening).
func TestListLengthEdges(t *testing.T) {
	for _, body := range []string{"", "42", `"text"`, "{bad", `{"items":[]}`, `{"other":[1,2]}`} {
		if n, _, ok := listLength(body); ok || n != 0 {
			t.Fatalf("listLength(%q) = %d ok=%v", body, n, ok)
		}
	}
	if n, field, ok := listLength(`{"data":[1,2,3],"items":[1]}`); !ok || n != 3 || field != "data" {
		t.Fatalf("listLength data = %d %q %v", n, field, ok)
	}
	if n, field, ok := listLength(`[1,2]`); !ok || n != 2 || field != "" {
		t.Fatalf("listLength top = %d %q %v", n, field, ok)
	}
}
