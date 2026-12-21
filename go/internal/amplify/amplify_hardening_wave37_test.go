package amplify

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave37 reviewer second pass (2026-12-20): verification
// vocabulary, nested/glued skip arguments, operation
// named "on", persisted-only batches, case-insensitive
// form/GET envelope keys, repeated BOMs, raw-document
// comma spelling, relative backslash templates, and
// Detail field-name forgery.

const wave37URL = "https://api.example.com/graphql"

func wave37Entries(method, rawURL, body string) []Entry {
	return Analyze([]models.Exchange{
		ex("alice", method, rawURL, 200, body),
	})
}

func wave37Has(entries []Entry, verdict string) bool {
	for _, e := range entries {
		if e.Verdict == verdict {
			return true
		}
	}
	return false
}

func TestWave37SensitiveVocabulary(t *testing.T) {
	for _, field := range []string{
		"identityVerification", "accountRecovery", "unlockAccount",
		"privateKeyCheck", "accessKeyVerify", "signOn", "logonAttempt",
		"securityQuestion", "securityAnswer",
	} {
		entries := wave37Entries("POST", wave37URL,
			gqlBody("{a:"+field+" b:"+field+" c:"+field+"}"))
		if !wave37Has(entries, VerdictSensitiveAlias) {
			t.Fatalf("%s aliased 3x not sensitive: %+v", field, entries)
		}
	}
}

func TestWave37SkipArgumentMustBeTopLevelIf(t *testing.T) {
	// Nested or glued `if` is not the directive's
	// condition: the aliases still execute.
	for _, directive := range []string{
		"@skip(opts:{if:true})",
		"@skip(xif:true)",
		"@include(opts:{a:1,if:false})",
	} {
		q := "{a:verifyOtp " + directive + " b:verifyOtp " + directive +
			" c:verifyOtp " + directive + "}"
		if entries := wave37Entries("POST", wave37URL, gqlBody(q)); !wave37Has(entries, VerdictSensitiveAlias) {
			t.Fatalf("%s removed aliases it should not: %+v", directive, entries)
		}
	}
	// The real condition still removes, in any position.
	q := "{a:verifyOtp @skip(other:1,if:true) b:verifyOtp @skip(if:true) c:verifyOtp @include(if:false)}"
	if entries := wave37Entries("POST", wave37URL, gqlBody(q)); wave37Has(entries, VerdictSensitiveAlias) {
		t.Fatalf("real @skip/@include not honoured: %+v", entries)
	}
	if !directiveSkips("skip", "(if:true)") || directiveSkips("skip", "(if:false)") ||
		!directiveSkips("include", "( if : false )") || directiveSkips("auth", "(if:true)") {
		t.Fatal("directiveSkips basic shapes wrong")
	}
}

func TestWave37OperationNamedOn(t *testing.T) {
	body := `{"query":"query on {a:verifyOtp b:verifyOtp c:verifyOtp}","operationName":"on"}`
	if entries := wave37Entries("POST", wave37URL, body); !wave37Has(entries, VerdictSensitiveAlias) {
		t.Fatalf("operation named on not measured: %+v", entries)
	}
}

func TestWave37PersistedOnlyBatch(t *testing.T) {
	persisted := "[" + strings.TrimSuffix(strings.Repeat(
		`{"extensions":{"persistedQuery":{"version":1}}},`, 10), ",") + "]"
	// GET: previously invisible entirely.
	entries := wave37Entries("GET", wave37URL, persisted)
	if !wave37Has(entries, VerdictBatchServed) {
		t.Fatalf("persisted-only GET batch = %+v, want batch served", entries)
	}
	// POST: a GraphQL batch, not a REST array pack.
	entries = wave37Entries("POST", wave37URL, persisted)
	if wave37Has(entries, VerdictRestArrayPack) || !wave37Has(entries, VerdictBatchServed) {
		t.Fatalf("persisted-only POST batch = %+v, want batch served only", entries)
	}
	for _, e := range entries {
		if e.MaxBatch != 10 {
			t.Fatalf("persisted MaxBatch = %d, want 10", e.MaxBatch)
		}
	}
}

func TestWave37EnvelopeKeyCasingAndBOM(t *testing.T) {
	q := "{a:verifyOtp b:verifyOtp c:verifyOtp}"
	// GET ?Query= beside the JSON envelope's "Query".
	entries := wave37Entries("GET", wave37URL+"?Query="+url.QueryEscape(q), "")
	if !wave37Has(entries, VerdictSensitiveAlias) {
		t.Fatalf("GET ?Query= not measured: %+v", entries)
	}
	// Form-encoded Query= likewise.
	entries = wave37Entries("POST", wave37URL, "Query="+url.QueryEscape(q))
	if !wave37Has(entries, VerdictSensitiveAlias) {
		t.Fatalf("form Query= not measured: %+v", entries)
	}
	// Repeated BOMs in front of the JSON envelope.
	entries = wave37Entries("POST", wave37URL, "\ufeff\ufeff"+gqlBody(q))
	if !wave37Has(entries, VerdictSensitiveAlias) {
		t.Fatalf("double-BOM envelope not measured: %+v", entries)
	}
	// Duplicate identical query keys must not crowd the
	// distinct worst variant out of the variant cap.
	body := "{" + strings.Repeat(`"query":"{ me }",`, 100) +
		`"query":"` + q + `"}`
	if entries := wave37Entries("POST", wave37URL, body); !wave37Has(entries, VerdictSensitiveAlias) {
		t.Fatalf("worst duplicate variant crowded out: %+v", entries)
	}
}

func TestWave37RawDocumentAndTemplateSpellings(t *testing.T) {
	q := "query,{a:verifyOtp b:verifyOtp c:verifyOtp}"
	if entries := wave37Entries("POST", wave37URL, q); !wave37Has(entries, VerdictSensitiveAlias) {
		t.Fatalf("raw query, document not measured: %+v", entries)
	}
	// Relative backslash path aggregates with the slash
	// spelling of the same endpoint.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", `/api\graphql`, 200, gqlBody("{a:verifyOtp b:verifyOtp c:verifyOtp}")),
		ex("alice", "POST", "/api/graphql", 200, gqlBody("{a:verifyOtp b:verifyOtp c:verifyOtp}")),
	})
	if len(entries) != 1 || entries[0].Template != "/api/graphql" || entries[0].Hits != 2 {
		t.Fatalf("backslash template split: %+v", entries)
	}
}

func TestWave37DetailFieldNameForgery(t *testing.T) {
	for _, field := range []string{
		"verifyOtp\nFORGED", "verifyOtp forged", "alice@example.com",
		"9verifyOtp", "verify-otp", "",
	} {
		e := Entry{Verdict: VerdictSensitiveAlias, SensitiveField: field,
			MaxSensitiveRepeats: 3, Hits: 1,
			Identities: []string{"alice"}, Statuses: []int{200}}
		detail := e.Detail()
		if strings.Contains(detail, "\n") || strings.Contains(detail, "FORGED") ||
			strings.Contains(detail, "alice@example.com") {
			t.Fatalf("field %q forged Detail: %q", field, detail)
		}
	}
	e := Entry{Verdict: VerdictSensitiveAlias, SensitiveField: "verifyOtp",
		MaxSensitiveRepeats: 3, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(e.Detail(), "sensitive field verifyOtp") {
		t.Fatalf("ordinary field name dropped: %q", e.Detail())
	}
}
