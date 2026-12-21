package amplify

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave9 hardening, 2026-12-20: a field named "mutation"
// is not a mutation operation, raw application/graphql
// bodies, mixed plain+aliased sensitive executions,
// api-key/session/captcha/JWT sensitive spellings,
// operation-level @skip/@include, empty-query envelopes
// not masking GET ?query=, and DoS caps (body size,
// duplicate-variant cross product, selection nesting).

func TestWave9FieldNamedMutationStaysQuiet(t *testing.T) {
	for _, q := range []string{
		"{ mutation { id } }",
		"{ mutation(code: 1) { id } }",
		"query { mutation { id } }",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, batchBody(10, q))})
		if verdicts(entries)[VerdictLargeBatch] {
			t.Fatalf("field named mutation %q must stay quiet: %+v", q, entries)
		}
	}
	// A real mutation in the pack is still loud.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(10, "mutation { redeem { ok } }"))})
	if !verdicts(entries)[VerdictLargeBatch] {
		t.Fatalf("real mutation batch must be loud: %+v", entries)
	}
}

func TestWave9RawGraphQLBody(t *testing.T) {
	for _, body := range []string{
		"mutation { a: verifyOtp b: verifyOtp c: verifyOtp }",
		"{ a: verifyOtp b: verifyOtp c: verifyOtp }",
		"# comment\nmutation { a: verifyOtp b: verifyOtp c: verifyOtp }",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "POST", gqlURL, 200, body)})
		if !verdicts(entries)[VerdictSensitiveAlias] {
			t.Fatalf("raw body %q: %+v", body, entries)
		}
	}
	// REST JSON and prose are not GraphQL documents.
	for _, body := range []string{
		`{"note":"a: verifyOtp b: verifyOtp c: verifyOtp"}`,
		"mutation of the species is slow",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "POST", gqlURL, 200, body)})
		if len(entries) != 0 {
			t.Fatalf("non-GraphQL body %q flagged: %+v", body, entries)
		}
	}
}

func TestWave9MixedPlainAndAliasedSensitive(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200,
			gqlBody("mutation { verifyOtp a: verifyOtp b: verifyOtp }"))})
	e := find(entries, VerdictSensitiveAlias)
	if e == nil || e.MaxSensitiveRepeats != 3 {
		t.Fatalf("mixed plain+aliased: %+v", entries)
	}
	// Plain repeats alone merge into one response key:
	// not an alias pack.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200,
			gqlBody("{ verifyOtp verifyOtp verifyOtp }"))})
	if verdicts(entries)[VerdictSensitiveAlias] {
		t.Fatalf("plain repeats flagged: %+v", entries)
	}
}

func TestWave9SensitiveSpellings(t *testing.T) {
	for _, field := range []string{
		"checkApiKey", "validateSession", "captchaCheck", "checkJwt",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery(field, 3)))})
		if !verdicts(entries)[VerdictSensitiveAlias] {
			t.Fatalf("field %s not sensitive: %+v", field, entries)
		}
	}
}

func TestWave9OperationLevelSkip(t *testing.T) {
	for _, q := range []string{
		"mutation @skip(if: true) { a: verifyOtp b: verifyOtp c: verifyOtp }",
		"query @include(if: false) { a: verifyOtp b: verifyOtp c: verifyOtp }",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlBody(q))})
		if len(entries) != 0 {
			t.Fatalf("skipped operation %q flagged: %+v", q, entries)
		}
	}
	// A variable-driven skip is unknown: still counted.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200,
			gqlBody("mutation($s: Boolean!) @skip(if: $s) { a: verifyOtp b: verifyOtp c: verifyOtp }"))})
	if !verdicts(entries)[VerdictSensitiveAlias] {
		t.Fatalf("variable skip must still count: %+v", entries)
	}
}

func TestWave9EmptyQueryEnvelopeKeepsGetFallback(t *testing.T) {
	q := "mutation{a:verifyOtp b:verifyOtp c:verifyOtp}"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", gqlURL+"?query="+strings.ReplaceAll(q, " ", "%20"),
			200, `{"query":""}`)})
	if !verdicts(entries)[VerdictSensitiveAlias] {
		t.Fatalf("empty body query masked GET query: %+v", entries)
	}
}

func TestWave9TemplateFoldsEmailAndTokenEquals(t *testing.T) {
	for rawURL, want := range map[string]string{
		"https://api.example.test/users/john.doe@example.com/graphql": "/users/{redacted}/graphql",
		"https://api.example.test/graphql/token=supersecretvalue123":  "/graphql/{id}",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", rawURL, 200, gqlBody(aliasQuery("verifyOtp", 3)))})
		if len(entries) != 1 || entries[0].Template != want {
			t.Fatalf("%s template: %+v, want %s", rawURL, entries, want)
		}
		if strings.Contains(entries[0].Detail(), "john.doe") ||
			strings.Contains(entries[0].Detail(), "supersecret") {
			t.Fatalf("Detail leaks: %q", entries[0].Detail())
		}
	}
}

func TestWave9DoSCaps(t *testing.T) {
	// Over-cap body is unmeasured, not parsed whole.
	big := gqlBody(aliasQuery("verifyOtp", 3) + strings.Repeat(" ", maxBodyScan))
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, big)}); len(entries) != 0 {
		t.Fatalf("over-cap body measured: %+v", entries)
	}
	// Duplicate query x operationName keys do not
	// cross-multiply without bound.
	var sb strings.Builder
	sb.WriteString("{")
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&sb, `"query":"{ me { id } }","operationName":"Op%d",`, i)
	}
	sb.WriteString(`"x":1}`)
	start := time.Now()
	Analyze([]models.Exchange{ex("alice", "POST", gqlURL, 200, sb.String())})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("duplicate-variant judging took %v", elapsed)
	}
	// Deep selection nesting: bounded, not quadratic
	// (20k levels took ~58s before the depth cap).
	deep := "{ " + strings.Repeat("a { ", 20000) + "x" + strings.Repeat(" }", 20000) + " }"
	start = time.Now()
	Analyze([]models.Exchange{ex("alice", "POST", gqlURL, 200, gqlBody(deep))})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("deep nesting took %v", elapsed)
	}
	// Many distinct identities on one entry stay linear.
	exchanges := make([]models.Exchange, 0, 5000)
	for i := 0; i < 5000; i++ {
		exchanges = append(exchanges, ex(fmt.Sprintf("user%d", i),
			"POST", gqlURL, 200, gqlBody(aliasQuery("verifyOtp", 3))))
	}
	start = time.Now()
	entries := Analyze(exchanges)
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("identity aggregation took %v", elapsed)
	}
	if e := find(entries, VerdictSensitiveAlias); e == nil || len(e.Identities) != 5000 {
		t.Fatalf("identities lost: %+v", entries)
	}
}
