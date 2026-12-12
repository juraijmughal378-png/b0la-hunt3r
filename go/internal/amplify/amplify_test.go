package amplify

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, rawURL string, status int, reqBody string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: rawURL,
		Status: status, RequestBody: reqBody}
}

func gqlBody(query string) string {
	b, _ := json.Marshal(map[string]any{"query": query})
	return string(b)
}

func batchBody(n int, query string) string {
	arr := make([]map[string]any, n)
	for i := range arr {
		arr[i] = map[string]any{"query": query}
	}
	b, _ := json.Marshal(arr)
	return string(b)
}

func restPackBody(objects, scalars int) string {
	arr := make([]any, 0, objects+scalars)
	for i := 0; i < objects; i++ {
		arr = append(arr, map[string]any{"op": "create", "n": i})
	}
	for i := 0; i < scalars; i++ {
		arr = append(arr, i)
	}
	b, _ := json.Marshal(arr)
	return string(b)
}

// aliasQuery builds a query aliasing field n times:
// a0: field a1: field ...
func aliasQuery(field string, n int) string {
	var sb strings.Builder
	sb.WriteString("mutation { ")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "a%d: %s ", i, field)
	}
	sb.WriteString("}")
	return sb.String()
}

func verdicts(entries []Entry) map[string]bool {
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
	}
	return seen
}

func find(entries []Entry, verdict string) *Entry {
	for i := range entries {
		if entries[i].Verdict == verdict {
			return &entries[i]
		}
	}
	return nil
}

const gqlURL = "https://api.example.test/graphql"

func TestLargeBatchBoundary(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(9, "{ me { id } }")),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictBatchServed || entries[0].Loud {
		t.Fatalf("batch of 9 is quiet batch_served only: %+v", entries)
	}
	if entries[0].MaxBatch != 9 {
		t.Fatalf("MaxBatch wrong: %+v", entries[0])
	}

	// Panel review 2026-12-12: a large pure-query batch is
	// quiet inventory (dashboard data-loaders); loudness
	// needs a mutation or sensitive field in the pack.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(10, "{ me { id } }")),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictBatchServed || entries[0].Loud {
		t.Fatalf("batch of 10 pure queries is quiet batch_served: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(10, "mutation { redeem { ok } }")),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLargeBatch || !entries[0].Loud {
		t.Fatalf("batch of 10 mutations is loud large_batch only: %+v", entries)
	}
	if entries[0].MaxBatch != 10 {
		t.Fatalf("MaxBatch wrong: %+v", entries[0])
	}
	if !strings.Contains(entries[0].Detail(), "up to 10 operations in one HTTP request") {
		t.Fatalf("detail should carry amplification factor: %s", entries[0].Detail())
	}
}

func TestBatchServedQuietAndSingleNotBatch(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(2, "{ me { id } }")),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictBatchServed {
		t.Fatalf("batch of 2 is quiet: %+v", entries)
	}

	// A one-element array is not a batch; its aliases
	// still count.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(1, "{ a: me { id } }")),
	})
	if verdicts(entries)[VerdictBatchServed] || verdicts(entries)[VerdictLargeBatch] {
		t.Fatalf("single-element array must not flag as batch: %+v", entries)
	}
	en := find(entries, VerdictAliasesServed)
	if en == nil || en.MaxBatch != 1 || en.MaxAliases != 1 {
		t.Fatalf("aliases from single-element array: %+v", entries)
	}
}

func TestBatchEmptyQueryStringsStillBatch(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(10, "")),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictBatchServed || entries[0].MaxBatch != 10 || entries[0].MaxAliases != 0 {
		t.Fatalf("empty-query operations still pack a (quiet) batch: %+v", entries)
	}
}

func TestManyAliasesBoundary(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery("name", 9))),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictAliasesServed || entries[0].Loud {
		t.Fatalf("9 aliases is quiet: %+v", entries)
	}
	if entries[0].MaxAliases != 9 {
		t.Fatalf("MaxAliases wrong: %+v", entries[0])
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery("name", 10))),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictManyAliases || !entries[0].Loud {
		t.Fatalf("10 aliases is loud, quiet suppressed: %+v", entries)
	}
	if !strings.Contains(entries[0].Detail(), "up to 10 operations in one HTTP request") {
		t.Fatalf("detail should carry amplification factor: %s", entries[0].Detail())
	}
}

func TestAliasesSummedAcrossBatch(t *testing.T) {
	// Two operations of five aliases each: ten alias
	// executions behind one HTTP request. The quiet
	// batch verdict is suppressed by the loud one.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(2, aliasQuery("name", 5))),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictManyAliases {
		t.Fatalf("aliases sum across batch operations: %+v", entries)
	}
	if entries[0].MaxAliases != 10 || entries[0].MaxBatch != 2 {
		t.Fatalf("maxima wrong: %+v", entries[0])
	}
}

func TestSensitiveAliasThreshold(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery("verifyOtp", 2))),
	})
	if verdicts(entries)[VerdictSensitiveAlias] {
		t.Fatalf("2 repeats must not flag sensitive: %+v", entries)
	}
	if len(entries) != 1 || entries[0].Verdict != VerdictAliasesServed {
		t.Fatalf("2 repeats is quiet aliases only: %+v", entries)
	}

	query := `mutation { a: verifyOtp(code: "111111") b: verifyOtp(code: "222222") c: verifyOtp(code: "333333") }`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(query)),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveAlias || !entries[0].Loud {
		t.Fatalf("3 repeats is loud sensitive only: %+v", entries)
	}
	en := entries[0]
	if en.MaxSensitiveRepeats != 3 || en.SensitiveField != "verifyOtp" || en.MaxAliases != 3 {
		t.Fatalf("sensitive maxima wrong: %+v", en)
	}
	detail := en.Detail()
	if !strings.Contains(detail, "verifyOtp") ||
		!strings.Contains(detail, "up to 3 operations in one HTTP request") {
		t.Fatalf("detail should name field and factor: %s", detail)
	}
	for _, secret := range []string{"111111", "222222", "333333", "code:"} {
		if strings.Contains(detail, secret) || strings.Contains(en.Template, secret) {
			t.Fatalf("detail/template leaked %q: %s / %s", secret, detail, en.Template)
		}
	}
}

func TestSensitiveFieldNames(t *testing.T) {
	fields := []string{
		"login", "signIn", "verifyOtp", "refreshToken",
		"resetPassword", "authCheck", "countryCode",
		"pinEntry", "mfaChallenge", "confirm2fa", "otp",
		"VerifyOTP", // case-insensitive match, name preserved
	}
	for _, field := range fields {
		t.Run(field, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery(field, 3))),
			})
			en := find(entries, VerdictSensitiveAlias)
			if en == nil || en.SensitiveField != field {
				t.Fatalf("%s x3 should flag sensitive: %+v", field, entries)
			}
		})
	}
}

func TestNonSensitiveRepeatsNotSensitive(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery("name", 3))),
	})
	if verdicts(entries)[VerdictSensitiveAlias] {
		t.Fatalf("name x3 is not sensitive: %+v", entries)
	}
	en := find(entries, VerdictAliasesServed)
	if en == nil || en.MaxSensitiveRepeats != 0 || en.SensitiveField != "" {
		t.Fatalf("quiet entry carries no sensitive maximum: %+v", entries)
	}
}

func TestSensitiveRepeatsAggregateAcrossBatchNotAcrossRequests(t *testing.T) {
	// One alias per operation, three operations, one
	// HTTP request: the brute-force shape.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(3, aliasQuery("verifyOtp", 1))),
	})
	en := find(entries, VerdictSensitiveAlias)
	if en == nil || en.MaxSensitiveRepeats != 3 || en.MaxBatch != 3 {
		t.Fatalf("repeats aggregate within one request: %+v", entries)
	}
	if len(entries) != 1 {
		t.Fatalf("quiet verdicts suppressed by loud: %+v", entries)
	}

	// Two repeats in each of two separate requests is
	// four guesses but no single amplified request.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery("verifyOtp", 2))),
		ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery("verifyOtp", 2))),
	})
	if verdicts(entries)[VerdictSensitiveAlias] {
		t.Fatalf("repeats must not aggregate across requests: %+v", entries)
	}
	en = find(entries, VerdictAliasesServed)
	if en == nil || en.Hits != 2 || en.MaxAliases != 2 {
		t.Fatalf("quiet entry dedupes both requests: %+v", entries)
	}
}

func TestArgumentsAndVariablesNotAliases(t *testing.T) {
	queries := []string{
		`query { user(id: 5, filter: {name: "x", role: ADMIN}) { name email } }`,
		`query($id: ID!, $n: Int = 3, $f: Filter = {a: 1}) { user(id: $id) { name } }`,
		`query { search(tags: ["a", "b"], opts: {limit: 10, sort: {by: "name"}}) { id } }`,
		`mutation { update(input: {name: "x", address: {city: "y"}}) { id } }`,
	}
	for _, q := range queries {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlBody(q)),
		})
		if len(entries) != 0 {
			t.Fatalf("argument name: value pairs are not aliases (%s): %+v", q, entries)
		}
	}
}

func TestAliasWithArgumentsAndDirective(t *testing.T) {
	query := `query { a: user(id: 5) @include(if: true) { b: name } c: email }`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(query)),
	})
	en := find(entries, VerdictAliasesServed)
	if en == nil || en.MaxAliases != 3 {
		t.Fatalf("aliases with arguments/directives count once each: %+v", entries)
	}
}

func TestStringsAndCommentsNotAliases(t *testing.T) {
	queries := []string{
		"query { search(q: \"a: b { c: d }\") { id } }",
		"query { search(q: \"escaped \\\": still string { x: y }\") { id } }",
		"query { search(q: \"\"\"block: string { x: y }\"\"\") { id } }",
		"query { search(q: \"\"\"esc \\\"\"\" still: block { x: y }\"\"\") { id } }",
		"query { me { id } } # a: verifyOtp b: verifyOtp c: verifyOtp",
		"query {\n  # note: x { y: z }\n  me { id }\n}",
	}
	for _, q := range queries {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlBody(q)),
		})
		if len(entries) != 0 {
			t.Fatalf("colons in strings/comments are not aliases (%s): %+v", q, entries)
		}
	}
}

func TestNestedAndFragmentAliases(t *testing.T) {
	query := `query { user { a: name } ...F } fragment F on User { b: email c: id }`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(query)),
	})
	en := find(entries, VerdictAliasesServed)
	if en == nil || en.MaxAliases != 3 {
		t.Fatalf("nested/fragment aliases count: %+v", entries)
	}
}

func TestAliasSpacing(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody("query {\n a\n :\n name\n}")),
	})
	en := find(entries, VerdictAliasesServed)
	if en == nil || en.MaxAliases != 1 {
		t.Fatalf("whitespace around colon is still an alias: %+v", entries)
	}
}

func TestGetQueryParam(t *testing.T) {
	q := aliasQuery("verifyOtp", 3)
	rawURL := gqlURL + "?query=" + url.QueryEscape(q)
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", rawURL, 200, ""),
	})
	en := find(entries, VerdictSensitiveAlias)
	if en == nil || en.Method != "GET" || en.Template != "/graphql" {
		t.Fatalf("GET ?query= aliases count: %+v", entries)
	}
	if strings.Contains(en.Template, "verifyOtp") || strings.Contains(en.Detail(), "a0:") {
		t.Fatalf("query text leaked: %s / %s", en.Template, en.Detail())
	}

	// A query parameter on a POST is not the executed
	// operation.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", rawURL, 200, ""),
	})
	if len(entries) != 0 {
		t.Fatalf("POST ?query= must be ignored: %+v", entries)
	}

	// A body envelope wins over the parameter.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", rawURL, 200, gqlBody("{ me { id } }")),
	})
	if len(entries) != 0 {
		t.Fatalf("body envelope takes precedence over ?query=: %+v", entries)
	}
}

func TestRefusedNotFlagged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 400, batchBody(20, "{ me { id } }")),
		ex("alice", "POST", gqlURL, 429, gqlBody(aliasQuery("verifyOtp", 5))),
		ex("alice", "POST", "https://api.example.test/items", 500, restPackBody(20, 0)),
		ex("alice", "POST", gqlURL, 199, batchBody(20, "{ me { id } }")),
		ex("alice", "POST", gqlURL, 300, batchBody(20, "{ me { id } }")),
	})
	if len(entries) != 0 {
		t.Fatalf("refused amplification is evidence a cap works: %+v", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 201, batchBody(10, "mutation { redeem { ok } }")),
		ex("alice", "POST", gqlURL, 299, batchBody(10, "mutation { redeem { ok } }")),
	})
	en := find(entries, VerdictLargeBatch)
	if en == nil || en.Hits != 2 {
		t.Fatalf("201/299 are served: %+v", entries)
	}
}

func TestRestArrayPack(t *testing.T) {
	items := "https://api.example.test/items"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", items, 200, restPackBody(9, 0)),
	})
	if len(entries) != 0 {
		t.Fatalf("pack of 9 must not flag: %+v", entries)
	}

	for _, method := range []string{"POST", "PUT", "PATCH", "post"} {
		entries = Analyze([]models.Exchange{
			ex("alice", method, items, 200, restPackBody(10, 0)),
		})
		en := find(entries, VerdictRestArrayPack)
		if en == nil || !en.Loud || en.MaxRestPack != 10 {
			t.Fatalf("%s pack of 10 is loud: %+v", method, entries)
		}
		if !strings.Contains(en.Detail(), "up to 10 operations in one HTTP request") {
			t.Fatalf("detail should carry amplification factor: %s", en.Detail())
		}
	}

	for _, method := range []string{"GET", "DELETE", "HEAD"} {
		entries = Analyze([]models.Exchange{
			ex("alice", method, items, 200, restPackBody(20, 0)),
		})
		if len(entries) != 0 {
			t.Fatalf("%s array body is not a mutating pack: %+v", method, entries)
		}
	}
}

func TestRestPackCountsObjectsOnly(t *testing.T) {
	items := "https://api.example.test/items"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", items, 200, restPackBody(9, 5)),
	})
	if len(entries) != 0 {
		t.Fatalf("9 objects + scalars is not a pack of 10: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", items, 200, restPackBody(10, 5)),
	})
	en := find(entries, VerdictRestArrayPack)
	if en == nil || en.MaxRestPack != 10 {
		t.Fatalf("pack size is the object count: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", items, 200, restPackBody(0, 20)),
	})
	if len(entries) != 0 {
		t.Fatalf("scalar array is data, not operations: %+v", entries)
	}
}

func TestGraphQLBatchIsNotRestPack(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(10, "{ me { id } }")),
	})
	if verdicts(entries)[VerdictRestArrayPack] {
		t.Fatalf("GraphQL batch must not double as REST pack: %+v", entries)
	}
	// A mixed array is not a GraphQL batch; on a mutating
	// method it measures as a REST pack.
	mixed := make([]any, 0, 10)
	for i := 0; i < 5; i++ {
		mixed = append(mixed, map[string]any{"query": "{ me { id } }"})
		mixed = append(mixed, map[string]any{"op": "create"})
	}
	b, _ := json.Marshal(mixed)
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, string(b)),
	})
	if !verdicts(entries)[VerdictRestArrayPack] || verdicts(entries)[VerdictLargeBatch] {
		t.Fatalf("mixed array is a REST pack, not a batch: %+v", entries)
	}
}

func TestQuietSuppressedOnlyBySameMethodTemplate(t *testing.T) {
	// Loud on another template: quiet survives.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(3, "{ me { id } }")),
		ex("alice", "POST", "https://api.example.test/other", 200, batchBody(12, "mutation { redeem { ok } }")),
	})
	if !verdicts(entries)[VerdictBatchServed] || !verdicts(entries)[VerdictLargeBatch] {
		t.Fatalf("quiet on other template survives: %+v", entries)
	}

	// Loud on another method, same template: quiet survives.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(3, "{ me { id } }")),
		ex("alice", "GET", gqlURL, 200, batchBody(12, "mutation { redeem { ok } }")),
	})
	if !verdicts(entries)[VerdictBatchServed] || !verdicts(entries)[VerdictLargeBatch] {
		t.Fatalf("quiet on other method survives: %+v", entries)
	}

	// Loud later, same method+template: earlier quiet drops.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(3, "{ me { id } }")),
		ex("alice", "POST", gqlURL, 200, batchBody(12, "mutation { redeem { ok } }")),
	})
	if verdicts(entries)[VerdictBatchServed] || len(entries) != 1 {
		t.Fatalf("quiet suppressed by later loud: %+v", entries)
	}

	// Any loud verdict suppresses, including a REST pack.
	items := "https://api.example.test/items"
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", items, 200, gqlBody("{ a: name }")),
		ex("alice", "POST", items, 200, restPackBody(10, 0)),
	})
	if verdicts(entries)[VerdictAliasesServed] || !verdicts(entries)[VerdictRestArrayPack] {
		t.Fatalf("REST loud suppresses quiet aliases: %+v", entries)
	}
}

func TestDedupeMaximaIdentitiesStatuses(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "https://api.example.test/graphql/123", 201, batchBody(12, "mutation { redeem { ok } }")),
		ex("alice", "POST", "https://api.example.test/graphql/456", 200, batchBody(15, "mutation { redeem { ok } }")),
		ex("bob", "POST", "https://api.example.test/graphql/789", 201, batchBody(11, "mutation { redeem { ok } }")),
	})
	if len(entries) != 1 {
		t.Fatalf("ID segments fold into one entry: %+v", entries)
	}
	en := entries[0]
	if en.Template != "/graphql/{id}" || en.Hits != 3 || en.MaxBatch != 15 {
		t.Fatalf("dedupe/maxima wrong: %+v", en)
	}
	if strings.Join(en.Identities, ",") != "alice,bob" {
		t.Fatalf("identities sorted/deduped: %+v", en.Identities)
	}
	if len(en.Statuses) != 2 || en.Statuses[0] != 200 || en.Statuses[1] != 201 {
		t.Fatalf("statuses sorted/deduped: %+v", en.Statuses)
	}
}

func TestTemplateFolding(t *testing.T) {
	token := "aB3dF6hJ9kL2mN5pQ8rS1tV4"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/g/"+token, 200, batchBody(10, "{ me { id } }")),
		ex("alice", "POST", "https://api.example.test/g/550e8400-e29b-41d4-a716-446655440000", 200, batchBody(10, "{ me { id } }")),
		ex("alice", "POST", "https://api.example.test/g/507f1f77bcf86cd799439011", 200, batchBody(10, "{ me { id } }")),
	})
	templates := map[string]bool{}
	for _, e := range entries {
		templates[e.Template] = true
		if strings.Contains(e.Template, token) {
			t.Fatalf("token segment leaked into template: %s", e.Template)
		}
	}
	if !templates["/g/{redacted}"] || !templates["/g/{id}"] || len(entries) != 2 {
		t.Fatalf("token redacted, uuid/objectid folded: %+v", entries)
	}
	if got := templateOf("://bad"); got != "/" {
		t.Fatalf("unparseable template = %q, want /", got)
	}
	if got := templateOf("https://api.example.test/"); got != "/" {
		t.Fatalf("root template = %q, want /", got)
	}
}

func TestSensitiveFieldTieDeterministic(t *testing.T) {
	verify := ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery("verifyOtp", 3)))
	login := ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery("login", 3)))
	for _, order := range [][]models.Exchange{{verify, login}, {login, verify}} {
		en := find(Analyze(order), VerdictSensitiveAlias)
		if en == nil || en.SensitiveField != "login" || en.MaxSensitiveRepeats != 3 || en.Hits != 2 {
			t.Fatalf("tie goes to lexicographically smaller field: %+v", en)
		}
	}
	// A larger repeat count replaces the field.
	bigger := ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery("verifyOtp", 5)))
	en := find(Analyze([]models.Exchange{login, bigger}), VerdictSensitiveAlias)
	if en == nil || en.SensitiveField != "verifyOtp" || en.MaxSensitiveRepeats != 5 {
		t.Fatalf("larger maximum names its field: %+v", en)
	}
}

func TestSortingLoudFirst(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/a", 200, batchBody(3, "{ me { id } }")),
		ex("alice", "POST", "https://api.example.test/z", 200, batchBody(12, "mutation { redeem { ok } }")),
		ex("alice", "GET", "https://api.example.test/z", 200, batchBody(12, "mutation { redeem { ok } }")),
		ex("alice", "POST", "https://api.example.test/a", 200, batchBody(12, "mutation "+aliasQuery("name", 1))),
	})
	// POST /a: batch 12 with 12 aliases total → large_batch
	// + many_aliases (verdict order). /z loud next, method
	// tiebreak GET before POST. GET /a quiet last despite
	// template /a.
	want := []string{
		"POST /a " + VerdictLargeBatch,
		"POST /a " + VerdictManyAliases,
		"GET /z " + VerdictLargeBatch,
		"POST /z " + VerdictLargeBatch,
		"GET /a " + VerdictBatchServed,
	}
	if len(entries) != len(want) {
		t.Fatalf("entries=%+v", entries)
	}
	for i, w := range want {
		got := entries[i].Method + " " + entries[i].Template + " " + entries[i].Verdict
		if got != w {
			t.Fatalf("order[%d]=%q want %q (all: %+v)", i, got, w, entries)
		}
	}
}

func TestMalformedIgnoredSafely(t *testing.T) {
	bodies := []string{
		"", "   ", "{not json", "[{\"query\": ", "123", `"string"`,
		"null", "true", "[]", "{}", `{"query": 123}`,
		`{"variables": {"id": 1}}`, `[{"query": 1}, {"query": 2}]`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, body),
		})
		if len(entries) != 0 {
			t.Fatalf("malformed body %q must not flag: %+v", body, entries)
		}
	}
	// Malformed queries measure zero, never crash.
	for _, q := range []string{"", "query {", "{ a: }", "{ a: 5 }", "not graphql", "{ a: name"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlBody(q)),
		})
		for _, e := range entries {
			if e.Verdict == VerdictSensitiveAlias || e.Verdict == VerdictManyAliases {
				t.Fatalf("malformed query %q flagged loud: %+v", q, entries)
			}
		}
	}
	// Unparseable URL is skipped even with a loud body.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "://bad", 200, batchBody(20, "{ me { id } }")),
	})
	if len(entries) != 0 {
		t.Fatalf("unparseable URL skipped: %+v", entries)
	}
	// No exchanges, no entries.
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("empty input: %+v", got)
	}
}

func TestScanAliasesScannerEdges(t *testing.T) {
	cases := []struct {
		query string
		want  int
	}{
		{`{ a: name }`, 1},
		{`{ name email }`, 0},
		{`query($x: Int) { a: name }`, 1},
		{`{ user(id: 5) { a: name } }`, 1},
		{`{ a: name } "unterminated b: email`, 1},
		{"{ a: name } \"\"\"unterminated b: email", 1},
		{`{ a: name } # comment b: email`, 1},
		{"} } { a: name }", 1},                // unbalanced close clamps
		{`query { user(id: 5 { a: name }`, 0}, // unclosed paren: inside arguments
		{`{ a: }`, 0},                         // dangling colon, no field
		{`{ a: 5 }`, 0},                       // colon then non-identifier
		{"{ f(q: \"abc\n) { a: name } }", 1},  // string ends at newline, scan recovers
		{`{ a: name } "abc\`, 1},              // escape at EOF
		{`{ _a1: _b2 }`, 1},                   // underscore/digit identifiers
		{`a: name`, 0},                        // outside any selection set
	}
	for _, tc := range cases {
		total, counts := scanAliases(tc.query)
		if total != tc.want {
			t.Errorf("scanAliases(%q)=%d want %d (counts %v)", tc.query, total, tc.want, counts)
		}
		sum := 0
		for _, n := range counts {
			sum += n
		}
		if sum != total {
			t.Errorf("scanAliases(%q) counts sum %d != total %d", tc.query, sum, total)
		}
	}
	_, counts := scanAliases(`{ a: name b: name c: email }`)
	if counts["name"] != 2 || counts["email"] != 1 {
		t.Fatalf("field counts wrong: %v", counts)
	}
}

func TestDetailAllVerdicts(t *testing.T) {
	base := Entry{Template: "/graphql", Method: "POST", Identities: []string{"alice"},
		Hits: 2, Statuses: []int{200}}
	cases := []struct {
		verdict string
		mutate  func(*Entry)
		want    string
	}{
		{VerdictSensitiveAlias, func(e *Entry) { e.MaxSensitiveRepeats = 4; e.SensitiveField = "verifyOtp" }, "verifyOtp"},
		{VerdictSensitiveAlias, func(e *Entry) { e.MaxSensitiveRepeats = 4 }, "a sensitive field"},
		{VerdictLargeBatch, func(e *Entry) { e.MaxBatch = 12 }, "up to 12 operations in one HTTP request"},
		{VerdictManyAliases, func(e *Entry) { e.MaxAliases = 11 }, "up to 11 operations in one HTTP request"},
		{VerdictRestArrayPack, func(e *Entry) { e.MaxRestPack = 13 }, "up to 13 operations in one HTTP request"},
		{VerdictBatchServed, func(e *Entry) { e.MaxBatch = 3 }, "batches of up to 3"},
		{VerdictAliasesServed, func(e *Entry) { e.MaxAliases = 2 }, "up to 2 aliases"},
		{"amplify_unknown", func(e *Entry) {}, "2 hit(s)"},
	}
	for _, tc := range cases {
		e := base
		e.Verdict = tc.verdict
		tc.mutate(&e)
		if d := e.Detail(); !strings.Contains(d, tc.want) || !strings.Contains(d, "alice") {
			t.Errorf("Detail(%s)=%q, want substring %q", tc.verdict, d, tc.want)
		}
	}
}

func TestDetailNeverEchoesVariables(t *testing.T) {
	body, _ := json.Marshal(map[string]any{
		"query":     aliasQuery("verifyOtp", 3),
		"variables": map[string]any{"code": "SENTINEL-SECRET-VALUE"},
	})
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, string(body)),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "SENTINEL") ||
		strings.Contains(entries[0].Template, "SENTINEL") ||
		strings.Contains(entries[0].SensitiveField, "SENTINEL") {
		t.Fatalf("variable value leaked: %+v / %s", entries[0], entries[0].Detail())
	}
}
