package amplify

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2026-12-19: identity/method/template
// leakage and lookalike splitting, document-shape FP/FN
// (variable-default headers, SDL definitions, unknown
// operationName, @skip on spreads and deep selections,
// fragment cycles), envelope shapes (BOM, case-variant
// keys, form-encoded, mixed/persisted batches, duplicate
// GET parameters) and sensitive-field vocabulary.

func h19Rendered(entries []Entry) string {
	var sb strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&sb, "%+v %s\n", e, e.Detail())
	}
	return sb.String()
}

func TestH19IdentityLeakageAndFolding(t *testing.T) {
	alias3 := aliasQuery("verifyOtp", 3)
	secret := "sk-live-" + "abcdef123456"
	for _, label := range []string{
		secret,
		"alice:" + secret,
		"alice/" + secret,
		"alice-" + secret,
		"alice@example.test",
		strings.Repeat("a", 300),
	} {
		entries := Analyze([]models.Exchange{
			ex(label, "POST", gqlURL, 200, gqlBody(alias3)),
		})
		if find(entries, VerdictSensitiveAlias) == nil {
			t.Fatalf("label %q: sensitive alias missing: %+v", label, entries)
		}
		rendered := h19Rendered(entries)
		if strings.Contains(rendered, secret) ||
			strings.Contains(rendered, "alice@example.test") ||
			strings.Contains(rendered, strings.Repeat("a", 129)) {
			t.Fatalf("label %q leaked: %s", label, rendered)
		}
	}
	// Two distinct secret labels stay distinct records.
	entries := Analyze([]models.Exchange{
		ex(secret, "POST", gqlURL, 200, gqlBody(alias3)),
		ex("sk-live-"+"zzzzzz999999", "POST", gqlURL, 200, gqlBody(alias3)),
	})
	en := find(entries, VerdictSensitiveAlias)
	if en == nil || len(en.Identities) != 2 {
		t.Fatalf("distinct secret labels merged: %+v", entries)
	}
	// Fullwidth, bidi, word-joiner and homoglyph spellings
	// aggregate with the plain label; an invisible-only
	// label mints no identity.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(alias3)),
		ex("ａｌｉｃｅ", "POST", gqlURL, 200, gqlBody(alias3)),
		ex("alice\u202e", "POST", gqlURL, 200, gqlBody(alias3)),
		ex("alice\u2060", "POST", gqlURL, 200, gqlBody(alias3)),
		ex("аlice", "POST", gqlURL, 200, gqlBody(alias3)),
		ex("\u2060\u202e", "POST", gqlURL, 200, gqlBody(alias3)),
	})
	en = find(entries, VerdictSensitiveAlias)
	if en == nil || en.Hits != 6 || len(en.Identities) != 1 || en.Identities[0] != "alice" {
		t.Fatalf("identity spellings split: %+v", entries)
	}
	if strings.ContainsAny(h19Rendered(entries), "\u202e\u2060") {
		t.Fatalf("format characters in output: %s", h19Rendered(entries))
	}
}

func TestH19MethodLeakageAndFolding(t *testing.T) {
	alias3 := aliasQuery("verifyOtp", 3)
	secret := "sk-live-" + "abcdef123456"
	entries := Analyze([]models.Exchange{
		ex("alice", "Bearer "+secret, gqlURL, 200, gqlBody(alias3)),
	})
	if strings.Contains(h19Rendered(entries), secret) ||
		strings.Contains(h19Rendered(entries), "SK-LIVE") {
		t.Fatalf("secret method leaked: %s", h19Rendered(entries))
	}
	// Fullwidth methods fold: POST packs and GET queries
	// are recognised, and aggregate with the plain verb.
	entries = Analyze([]models.Exchange{
		ex("alice", "ＰＯＳＴ", "https://api.example.test/items", 200, restPackBody(10, 0)),
	})
	if find(entries, VerdictRestArrayPack) == nil {
		t.Fatalf("fullwidth POST pack missed: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "ＧＥＴ", gqlURL+"?query="+url.QueryEscape(alias3), 200, ""),
		ex("alice", "GET", gqlURL+"?query="+url.QueryEscape(alias3), 200, ""),
	})
	en := find(entries, VerdictSensitiveAlias)
	if en == nil || en.Hits != 2 || en.Method != "GET" {
		t.Fatalf("fullwidth GET split/missed: %+v", entries)
	}
	// Bidi inside a method neither splits nor rides out.
	entries = Analyze([]models.Exchange{
		ex("alice", "PO\u202eST", gqlURL, 200, gqlBody(alias3)),
		ex("alice", "POST", gqlURL, 200, gqlBody(alias3)),
	})
	en = find(entries, VerdictSensitiveAlias)
	if en == nil || en.Hits != 2 || en.Method != "POST" {
		t.Fatalf("bidi method split: %+v", entries)
	}
	// An unbounded method is capped/redacted.
	entries = Analyze([]models.Exchange{
		ex("alice", strings.Repeat("X", 300), gqlURL, 200, gqlBody(alias3)),
	})
	if strings.Contains(h19Rendered(entries), strings.Repeat("X", 33)) {
		t.Fatalf("long method printed whole: %s", h19Rendered(entries))
	}
}

func TestH19TemplateLeakageAndFolding(t *testing.T) {
	alias3 := aliasQuery("verifyOtp", 3)
	// Bidi segment folds with the plain route.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/graphql\u202e", 200, gqlBody(alias3)),
		ex("alice", "POST", gqlURL, 200, gqlBody(alias3)),
		ex("alice", "POST", "https://api.example.test/ｇｒａｐｈｑｌ", 200, gqlBody(alias3)),
	})
	en := find(entries, VerdictSensitiveAlias)
	if en == nil || en.Hits != 3 || en.Template != "/graphql" {
		t.Fatalf("template spellings split: %+v", entries)
	}
	// Colon credential pair never prints its value; plain
	// word pairs stay structure.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/user:hunter2secretvalue", 200, gqlBody(alias3)),
		ex("alice", "POST", "https://api.example.test/en:us/graphql", 200, gqlBody(alias3)),
	})
	rendered := h19Rendered(entries)
	if strings.Contains(rendered, "hunter2secretvalue") {
		t.Fatalf("colon credential leaked: %s", rendered)
	}
	foundPlain := false
	for _, e := range entries {
		if strings.Contains(e.Template, "en:us") {
			foundPlain = true
		}
	}
	if !foundPlain {
		t.Fatalf("plain colon pair folded away: %+v", entries)
	}
	// A long wordy segment is capped.
	long := strings.Repeat("abc-", 100) + "graphql"
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/"+long, 200, gqlBody(alias3)),
	})
	if strings.Contains(h19Rendered(entries), long) {
		t.Fatalf("long segment printed whole: %s", h19Rendered(entries))
	}
}

func TestH19SensitiveFieldNameNotPrintedWhole(t *testing.T) {
	longField := "verifyOtp" + strings.Repeat("x", 300)
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery(longField, 3))),
	})
	en := find(entries, VerdictSensitiveAlias)
	if en == nil || en.MaxSensitiveRepeats != 3 {
		t.Fatalf("long sensitive field missed: %+v", entries)
	}
	if strings.Contains(h19Rendered(entries), longField) {
		t.Fatalf("long field name printed whole: %s", h19Rendered(entries))
	}
	secretField := "sk_live_token" + "abcdef123456"
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery(secretField, 3))),
	})
	if find(entries, VerdictSensitiveAlias) == nil {
		t.Fatalf("secret-shaped sensitive field missed: %+v", entries)
	}
	if strings.Contains(h19Rendered(entries), secretField) {
		t.Fatalf("secret-shaped field name leaked: %s", h19Rendered(entries))
	}
	// Ordinary field names still named.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery("verifyOtp", 3))),
	})
	if en := find(entries, VerdictSensitiveAlias); en == nil || en.SensitiveField != "verifyOtp" {
		t.Fatalf("ordinary field name lost: %+v", entries)
	}
}

func TestH19DocumentHeaderShapes(t *testing.T) {
	// Object literal in variable defaults / directive
	// arguments sits in the header, not the selection set.
	for _, q := range []string{
		"mutation M($input: Filter = {a: 1}) { a1: verifyOtp a2: verifyOtp a3: verifyOtp }",
		"mutation M @dir(arg: {x: 1}) { a1: verifyOtp a2: verifyOtp a3: verifyOtp }",
		"query Q($f: Filter = {deep: {deeper: 1}}) { a1: login a2: login a3: login }",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlBody(q)),
		})
		if find(entries, VerdictSensitiveAlias) == nil {
			t.Fatalf("header-object document missed: %q -> %+v", q, entries)
		}
	}
	// SDL definitions are not executed operations.
	for _, q := range []string{
		"type Mutation { a1: verifyOtp a2: verifyOtp a3: verifyOtp } query { me }",
		"extend type Mutation { a1: verifyOtp a2: verifyOtp a3: verifyOtp } query { me }",
		"scalar DateTime query { me }",
		"directive @auth on FIELD_DEFINITION query { me }",
		"schema { query: Query } query { me }",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlBody(q)),
		})
		if len(entries) != 0 {
			t.Fatalf("SDL counted as operation: %q -> %+v", q, entries)
		}
	}
	// operationName naming no operation executes nothing.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200,
			`{"query":"mutation B { a1: verifyOtp a2: verifyOtp a3: verifyOtp }","operationName":"Nope"}`),
	})
	if len(entries) != 0 {
		t.Fatalf("unknown operationName counted: %+v", entries)
	}
}

func TestH19SkippedSpreadsAndDeepSelections(t *testing.T) {
	for _, q := range []string{
		// @skip on a fragment spread skips the whole fragment.
		"mutation { ...F @skip(if: true) } fragment F on Mutation { a1: verifyOtp a2: verifyOtp a3: verifyOtp a4: verifyOtp a5: verifyOtp }",
		"mutation { ...F @include(if: false) } fragment F on Mutation { a1: verifyOtp a2: verifyOtp a3: verifyOtp }",
		// @skip on an inline fragment with deep nesting.
		"mutation { ... on Mutation @skip(if: true) { wrap { deep { a1: verifyOtp a2: verifyOtp a3: verifyOtp } } } }",
		"mutation { ... @skip(if: true) { wrap { deep { a1: verifyOtp a2: verifyOtp a3: verifyOtp } } } }",
		// Skipped field whose selection nests deeper than
		// one level.
		"mutation { wrap @skip(if: true) { profile { settings { a1: verifyOtp a2: verifyOtp a3: verifyOtp } } } }",
		"mutation { a1: wrap @include(if: false) { profile { settings { deep { a2: verifyOtp a3: verifyOtp a4: verifyOtp } } } } }",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlBody(q)),
		})
		if find(entries, VerdictSensitiveAlias) != nil {
			t.Fatalf("skipped shape counted: %q -> %+v", q, entries)
		}
	}
	// Unskipped spread still multiplies; a skipped field
	// inside a spread fragment is still removed.
	q := "mutation { ...F ...F ...F } fragment F on Mutation { a: verifyOtp b: verifyOtp @skip(if: true) }"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(q)),
	})
	en := find(entries, VerdictSensitiveAlias)
	if en == nil || en.MaxSensitiveRepeats != 3 {
		t.Fatalf("spread multiply/skip-inside broken: %+v", entries)
	}
	// @skip(if: false) / @include(if: true) execute.
	q = "mutation { a1: verifyOtp @skip(if: false) a2: verifyOtp @include(if: true) a3: verifyOtp }"
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(q)),
	})
	if find(entries, VerdictSensitiveAlias) == nil {
		t.Fatalf("executing directives dropped: %+v", entries)
	}
}

func TestH19FragmentCycleBounded(t *testing.T) {
	for _, q := range []string{
		"mutation { ...F } fragment F on Mutation { a: verifyOtp ...F }",
		"mutation { ...F } fragment F on Mutation { ...F }",
		"mutation { ...F } fragment F on Mutation { ...G } fragment G on Mutation { ...F }",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlBody(q)),
		})
		// Must terminate with a bounded measure.
		for _, e := range entries {
			if e.MaxAliases > 100000 {
				t.Fatalf("cycle expansion unbounded: %q -> %+v", q, e)
			}
		}
	}
}

func TestH19BatchDangerousFieldPosition(t *testing.T) {
	// An undefined fragment spread name is not a field
	// execution, however sensitive it sounds.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(10, "query { ...VerifyOtpFragment }")),
	})
	if find(entries, VerdictLargeBatch) != nil {
		t.Fatalf("spread name made batch loud: %+v", entries)
	}
	// A field literally named "on" does not hide the
	// sensitive field after it.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(10, "query { on login }")),
	})
	if find(entries, VerdictLargeBatch) == nil {
		t.Fatalf("login after on-field missed: %+v", entries)
	}
	// Type condition still not a field.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(10, "query { ... on Login { user } }")),
	})
	if find(entries, VerdictLargeBatch) != nil {
		t.Fatalf("type condition made batch loud: %+v", entries)
	}
}

func TestH19EnvelopeShapes(t *testing.T) {
	alias3 := aliasQuery("verifyOtp", 3)
	// BOM-prefixed JSON envelope.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, "\ufeff"+gqlBody(alias3)),
	})
	if find(entries, VerdictSensitiveAlias) == nil {
		t.Fatalf("BOM envelope missed: %+v", entries)
	}
	// Case-variant envelope keys (struct-decoding servers
	// accept them; worst-first across spellings).
	for _, body := range []string{
		`{"Query":"mutation { a1: verifyOtp a2: verifyOtp a3: verifyOtp }"}`,
		`{"QUERY":"mutation { a1: verifyOtp a2: verifyOtp a3: verifyOtp }"}`,
		`{"query":"query { user }","Query":"mutation { a1: verifyOtp a2: verifyOtp a3: verifyOtp }"}`,
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, body),
		})
		if find(entries, VerdictSensitiveAlias) == nil {
			t.Fatalf("case-variant envelope missed: %s -> %+v", body, entries)
		}
	}
	// Form-encoded GraphQL POST.
	form := url.Values{"query": {alias3}, "operationName": {""}}.Encode()
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, form),
	})
	if find(entries, VerdictSensitiveAlias) == nil {
		t.Fatalf("form-encoded GraphQL missed: %+v", entries)
	}
	// Duplicate GET query parameters judged worst-first.
	dupGET := gqlURL + "?query=" + url.QueryEscape("{ me }") +
		"&query=" + url.QueryEscape(alias3)
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", dupGET, 200, ""),
	})
	if find(entries, VerdictSensitiveAlias) == nil {
		t.Fatalf("duplicate GET query variant hidden: %+v", entries)
	}
}

func TestH19MixedAndPersistedBatch(t *testing.T) {
	// Nine mutation operations plus one junk element is
	// still a served batch of nine.
	mixed := "[" + strings.TrimSuffix(strings.Repeat(`{"query":"mutation { redeem }"},`, 9), ",") + `,"junk"]`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, mixed),
	})
	en := find(entries, VerdictBatchServed)
	if en == nil || en.MaxBatch != 9 {
		t.Fatalf("mixed batch missed: %+v", entries)
	}
	// Nine mutations plus a persisted-query operation is
	// a batch of ten, loud, not a REST pack.
	persisted := "[" + strings.TrimSuffix(strings.Repeat(`{"query":"mutation { redeem }"},`, 9), ",") +
		`,{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}]`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, persisted),
	})
	en = find(entries, VerdictLargeBatch)
	if en == nil || en.MaxBatch != 10 || find(entries, VerdictRestArrayPack) != nil {
		t.Fatalf("persisted batch mismeasured: %+v", entries)
	}
	// One query-bearing object among REST objects stays a
	// REST pack, not a batch.
	rest := `[{"query":"shoes"},` +
		strings.TrimSuffix(strings.Repeat(`{"op":"create"},`, 9), ",") + `]`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/items", 200, rest),
	})
	if find(entries, VerdictRestArrayPack) == nil {
		t.Fatalf("REST pack with query field lost: %+v", entries)
	}
}

func TestH19SensitiveVocabulary(t *testing.T) {
	for _, field := range []string{
		"passphrase", "passkey", "secretAnswer",
		"credentialCheck", "magicLink", "challenge",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery(field, 3))),
		})
		if find(entries, VerdictSensitiveAlias) == nil {
			t.Fatalf("%s x3 should flag sensitive: %+v", field, entries)
		}
	}
}

func TestH19DetailScrubsHandBuilt(t *testing.T) {
	secret := "sk-live-" + "abcdef123456"
	e := Entry{
		Template: "/graphql", Method: "POST",
		Verdict: VerdictSensitiveAlias, Loud: true,
		MaxSensitiveRepeats: 3, SensitiveField: secret,
		Identities: []string{secret, "alice@example.test"},
		Hits:       1, Statuses: []int{200},
	}
	detail := e.Detail()
	if strings.Contains(detail, secret) ||
		strings.Contains(detail, "alice@example.test") {
		t.Fatalf("hand-built Detail leaked: %s", detail)
	}
}
