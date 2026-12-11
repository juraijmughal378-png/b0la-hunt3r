package rebind

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were scalarString's float/scientific
// forms, bodyFields' empty body and form-body field
// filter, opaqueIDSegment's digit/non-alphanumeric
// branches, templateOf's unparseable URL and token
// segment, referencesIn's non-reference query field,
// Detail's known-provenance sentence, Analyze's
// unknown-inconclusive default, and the sort's
// severity/template/identity tiebreaks.
func TestScalarStringAndBodyFieldsEdges(t *testing.T) {
	if _, ok := scalarString(json.Number("1.5")); ok {
		t.Fatalf("float must not be a scalar ID")
	}
	if _, ok := scalarString(json.Number("1e3")); ok {
		t.Fatalf("scientific notation must not be a scalar ID")
	}
	if _, ok := scalarString(json.Number("1E3")); ok {
		t.Fatalf("capital-E scientific notation must not be a scalar ID")
	}
	if s, ok := scalarString(json.Number("4242")); !ok || s != "4242" {
		t.Fatalf("integer = %q, %v", s, ok)
	}
	if _, ok := scalarString(true); ok {
		t.Fatalf("bool must not be a scalar ID")
	}
	if got := bodyFields("", isReferenceField); len(got) != 0 {
		t.Fatalf("empty body = %v", got)
	}
	// Form body: only reference fields are collected.
	fields := bodyFields("note=hello&order_id=4242", isReferenceField)
	if len(fields) != 1 || len(fields["order_id"]) != 1 {
		t.Fatalf("form fields = %v", fields)
	}
}

func TestOpaqueIDSegmentBranches(t *testing.T) {
	if !opaqueIDSegment("abc12345") {
		t.Fatalf("letters+digits, len 8, must be opaque")
	}
	if opaqueIDSegment("abcdefgh") {
		t.Fatalf("letters only must not be opaque")
	}
	if opaqueIDSegment("abc!1234") {
		t.Fatalf("non-alphanumeric must not be opaque")
	}
	if opaqueIDSegment("abc12") {
		t.Fatalf("short segment must not be opaque")
	}
	if opaqueIDSegment("12345678") {
		t.Fatalf("digits only must not be opaque")
	}
}

func TestTemplateOfEdges(t *testing.T) {
	if got := templateOf("://bad url"); got != "/" {
		t.Fatalf("unparseable = %q, want /", got)
	}
	// A 32+ hex segment with a letter is a token-shaped
	// segment by the shared rule: redacted, never printed.
	if got := templateOf("https://api.example.test/v1/a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"); got != "/v1/{redacted}" {
		t.Fatalf("token segment template = %q", got)
	}
	if got := templateOf("https://api.example.test/v1/orders/4242"); got != "/v1/orders/{id}" {
		t.Fatalf("numeric template = %q", got)
	}
}

func TestReferencesInSkipsNonReferenceQuery(t *testing.T) {
	ex := ex("bob", "POST", "https://api.example.test/v1/documents?page=2&order_id=4242", 200, "", "")
	refs := referencesIn(ex)
	if len(refs) != 1 || refs[0].field != "order_id" || refs[0].location != LocationQuery {
		t.Fatalf("refs = %+v", refs)
	}
}

func TestDetailKnownProvenance(t *testing.T) {
	e := Entry{Method: "PATCH", Template: "/api/documents/{id}", Field: "project_id",
		Location: LocationBody, SourceIdentity: "alice", UsingIdentity: "bob",
		Hits: 2, Served: 1, Refused: 1, DistinctValues: 1, Verdict: VerdictCrossServed}
	got := e.Detail()
	if !strings.Contains(got, "first disclosed to alice") || !strings.Contains(got, "bob bound project_id") {
		t.Fatalf("detail = %q", got)
	}
	u := Entry{Method: "POST", Template: "/api/documents", Field: "parent_id",
		Location: LocationBody, UsingIdentity: "bob",
		Hits: 1, Served: 1, DistinctValues: 1, Verdict: VerdictUnknownServed}
	if got := u.Detail(); !strings.Contains(got, "no disclosure provenance") {
		t.Fatalf("unknown detail = %q", got)
	}
}

func TestAnalyzeUnknownInconclusive(t *testing.T) {
	// A 500 is neither served nor refused: no verdict
	// evidence, no disclosure provenance.
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "https://api.example.test/v1/documents", 500, `{"parent_id":"parent-123456"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnknownInconc {
		t.Fatalf("entries = %+v, want one unknown-inconclusive", entries)
	}
}

func TestAnalyzeSortTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Unknown-served (severity 2) on /z template.
		ex("bob", "POST", "https://api.example.test/z/docs", 201, `{"parent_id":"parent-123456"}`, `{}`),
		// Cross-served (severity 0) on /a template.
		ex("alice", "GET", "https://api.example.test/projects", 200, "", `[{"project_id":"proj-123456"}]`),
		ex("bob", "PATCH", "https://api.example.test/a/docs/123456", 200, `{"project_id":"proj-123456"}`, `{}`),
		// Cross-served (severity 0) on /b template, two
		// identities binding the same field.
		ex("alice", "GET", "https://api.example.test/projects", 200, "", `[{"project_id":"proj-123456"}]`),
		ex("carol", "PATCH", "https://api.example.test/b/docs/123456", 200, `{"project_id":"proj-123456"}`, `{}`),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3: %+v", len(entries), entries)
	}
	// Severity first: both cross-served (0) before
	// unknown-served (2); within severity 0, template
	// order decides.
	if entries[0].Verdict != VerdictCrossServed || entries[0].Template != "/a/docs/{id}" {
		t.Fatalf("first = %+v", entries[0])
	}
	if entries[1].Verdict != VerdictCrossServed || entries[1].Template != "/b/docs/{id}" {
		t.Fatalf("second = %+v", entries[1])
	}
	if entries[2].Verdict != VerdictUnknownServed {
		t.Fatalf("third = %+v", entries[2])
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were the unknown-refused verdict
// (every use refused, no known provenance) and the
// sort's UsingIdentity tiebreak.
func TestAnalyzeUnknownRefused(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "https://api.example.test/v1/documents", 403, `{"parent_id":"parent-123456"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnknownRefused {
		t.Fatalf("entries = %+v, want one unknown-refused", entries)
	}
}

func TestAnalyzeSortIdentityTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/projects", 200, "", `[{"project_id":"proj-123456"}]`),
		// Bob and carol bind the same field on the
		// same template: same verdict, template and
		// field — identity order decides.
		ex("carol", "PATCH", "https://api.example.test/a/docs/123456", 200, `{"project_id":"proj-123456"}`, `{}`),
		ex("bob", "PATCH", "https://api.example.test/a/docs/123456", 200, `{"project_id":"proj-123456"}`, `{}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2: %+v", len(entries), entries)
	}
	if entries[0].UsingIdentity != "bob" || entries[1].UsingIdentity != "carol" {
		t.Fatalf("order = %s, %s", entries[0].UsingIdentity, entries[1].UsingIdentity)
	}
}
