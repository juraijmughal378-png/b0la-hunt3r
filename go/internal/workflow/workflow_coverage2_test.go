package workflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Entry.Detail (never called
// in tests at all), parsePath's token-segment and
// unparseable-URL branches, and opaqueIDSegment's
// separator/short branches. The existing ex()
// helper from workflow_test.go is reused.
func TestDetail(t *testing.T) {
	e := Entry{
		Template: "/api/documents/{id}/publish", Transitions: []string{"publish"},
		Hits: 3, Served: 2, Refused: 1, ServedBy: []string{"alice", "bob"},
		DistinctObjects: 2, CrossObjects: 1,
	}
	got := e.Detail()
	for _, want := range []string{
		"/api/documents/{id}/publish", "publish", "3 hit(s)", "2 served to alice,bob",
		"1 refused", "2 distinct object(s)", "1 crossed identities",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Detail = %q, want it to contain %q", got, want)
		}
	}
}

func TestParsePathTokenSegmentAndUnparseable(t *testing.T) {
	// A token-shaped segment folds to {redacted} and
	// still counts as the object ID when it is one.
	template, transition, objectID := parsePath("https://api.example.test/v1/documents/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature/publish")
	if !strings.Contains(template, "{redacted}") {
		t.Fatalf("template = %q, want {redacted}", template)
	}
	if transition != "publish" {
		t.Fatalf("transition = %q, want publish", transition)
	}
	// A dotted JWT segment folds to {redacted} but is
	// NOT recorded as the object ID: isIDSegment
	// rejects dotted segments, so the token value is
	// never carried. That is the design, pinned here.
	if objectID != "" {
		t.Fatalf("dotted token segment must not become the object ID, got %q", objectID)
	}
	// Unparseable URL templates to "/".
	template, transition, objectID = parsePath("://bad url")
	if template != "/" || transition != "" || objectID != "" {
		t.Fatalf("unparseable = %q %q %q", template, transition, objectID)
	}
	// A hyphenated transition word is recognised.
	template, transition, _ = parsePath("https://api.example.test/v1/documents/42/re-activate")
	if transition != "activate" && transition != "re" {
		t.Fatalf("transition = %q", transition)
	}
	if !strings.Contains(template, "{id}") {
		t.Fatalf("template = %q, want {id}", template)
	}
}

func TestOpaqueIDSegmentBranches(t *testing.T) {
	if opaqueIDSegment("short1") {
		t.Fatalf("7 chars must not be opaque")
	}
	if opaqueIDSegment("abcdefgh") {
		t.Fatalf("letters-only must not be opaque")
	}
	if opaqueIDSegment("12345678") {
		t.Fatalf("digits-only must not be opaque")
	}
	if opaqueIDSegment("abc123-def") {
		t.Fatalf("separator must not be opaque")
	}
	if !opaqueIDSegment("a1b2c3d4") {
		t.Fatalf("8 mixed chars must be opaque")
	}
}

func TestDetailViaAnalyze(t *testing.T) {
	// Detail is also the text Collect prints: an
	// Analyze entry's Detail must be value-free and
	// complete.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/documents/42/publish", 200),
		ex("bob", "POST", "https://api.example.test/v1/documents/42/publish", 200),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	got := entries[0].Detail()
	if !strings.Contains(got, "2 served to alice,bob") {
		t.Fatalf("detail = %q", got)
	}
	if strings.Contains(got, "42") {
		t.Fatalf("object ID leaked into detail: %q", got)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were parsePath's plain ID
// segment (numeric, not a token) and the sort's
// template tiebreak.
func TestParsePathNumericSegment(t *testing.T) {
	template, transition, objectID := parsePath("https://api.example.test/v1/documents/42/publish")
	if template != "/v1/documents/{id}/publish" || transition != "publish" || objectID != "42" {
		t.Fatalf("parse = (%q, %q, %q)", template, transition, objectID)
	}
	// A UUID segment is an ID too, not a token.
	template, _, objectID = parsePath("https://api.example.test/v1/documents/550e8400-e29b-41d4-a716-446655440000/approve")
	if template != "/v1/documents/{id}/approve" || objectID != "550e8400-e29b-41d4-a716-446655440000" {
		t.Fatalf("uuid parse = (%q, %q)", template, objectID)
	}
	// A 32-hex segment is BOTH token-shaped (models:
	// 32+ hex with a letter) and ID-shaped
	// (workflow's opaque ID): it folds to {redacted}
	// and still records the object ID.
	template, transition, objectID = parsePath("https://api.example.test/v1/documents/a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6/publish")
	if template != "/v1/documents/{redacted}/publish" || transition != "publish" || objectID != "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6" {
		t.Fatalf("hex parse = (%q, %q, %q)", template, transition, objectID)
	}
}

func TestAnalyzeSortTemplateTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/documents/42/publish", 200),
		ex("alice", "POST", "https://api.example.test/v1/documents/42/archive", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	// Same verdict: template order decides.
	if entries[0].Template != "/v1/documents/{id}/archive" || entries[1].Template != "/v1/documents/{id}/publish" {
		t.Fatalf("order = %s, %s", entries[0].Template, entries[1].Template)
	}
}
