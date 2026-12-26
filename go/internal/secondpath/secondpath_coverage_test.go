package secondpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the branches the main suite does
// not reach: floating references (query, body, bare
// UUID, dedupe), hint shapes, and collection naming.

func TestHintOfShapes(t *testing.T) {
	cases := map[string]string{
		"id":          "",
		"ids":         "",
		"user_id":     "user",
		"document_id": "document",
		"order_ids":   "order",
		"USER_ID":     "user",
		"random":      "",
	}
	for key, want := range cases {
		if got := hintOf(key); got != want {
			t.Errorf("hintOf(%q) = %q, want %q", key, got, want)
		}
	}
}

func TestTemplateCollectionShapes(t *testing.T) {
	cases := map[string]string{
		"/api/documents/batch":          "documents",
		"/workshop/api/shop/orders/all": "orders",
		"/api/documents/{id}":           "documents",
		"/api/documents":                "documents",
		"/api/users/{id}/documents":     "documents",
		"/api/export":                   "api",
	}
	for template, want := range cases {
		if got := templateCollection(template); got != want {
			t.Errorf("templateCollection(%q) = %q, want %q", template, got, want)
		}
	}
}

func TestFloatingRefsFromQueryAndBody(t *testing.T) {
	// A family needs a path-anchored object AND a
	// floating reference to the same ID on another
	// template. Two templates, same document ID: one
	// anchored in the path, one floating in the query.
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/550e8400-e29b-41d4-a716-446655440000", 200, "", ""),
		ex("alice", "GET", "http://lab/api/search?document_id=550e8400-e29b-41d4-a716-446655440000", 200, "", ""),
	})
	if len(families) != 1 {
		t.Fatalf("families=%+v", families)
	}
	if families[0].ObjectID != "550e8400-e29b-41d4-a716-446655440000" {
		t.Fatalf("object=%q", families[0].ObjectID)
	}
}

func TestFloatingRefsFromBodyAndBareUUID(t *testing.T) {
	// Floating reference from a request body ID field,
	// and from a bare UUID in a response body.
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/550e8400-e29b-41d4-a716-446655440000", 200, "", ""),
		ex("alice", "POST", "http://lab/api/share", 200, `{"document_id": "550e8400-e29b-41d4-a716-446655440000"}`, ""),
		ex("alice", "GET", "http://lab/api/feed", 200, "", `{"ref": "550e8400-e29b-41d4-a716-446655440000"}`),
	})
	if len(families) != 1 {
		t.Fatalf("families=%+v", families)
	}
	// Same ID floating twice on the same template is one
	// reference, not two families.
	families = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/550e8400-e29b-41d4-a716-446655440000", 200, "", ""),
		ex("alice", "GET", "http://lab/api/search?document_id=550e8400-e29b-41d4-a716-446655440000&document_id=550e8400-e29b-41d4-a716-446655440000", 200, "", ""),
	})
	if len(families) != 1 {
		t.Fatalf("dedupe families=%+v", families)
	}
}

func TestFloatingRefsNeedSecondTemplate(t *testing.T) {
	// An anchored object with only floating references
	// on its OWN template is not a second path.
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/550e8400-e29b-41d4-a716-446655440000", 200, "", ""),
		ex("alice", "GET", "http://lab/api/documents/550e8400-e29b-41d4-a716-446655440000?document_id=550e8400-e29b-41d4-a716-446655440000", 200, "", ""),
	})
	if len(families) != 0 {
		t.Fatalf("same-template float reported: %+v", families)
	}
}

func TestAnchoredRefsDedupeAndFirstSegment(t *testing.T) {
	refs := anchoredRefs(ex("alice", "GET", "http://lab/api/documents/550e8400-e29b-41d4-a716-446655440000/comments/550e8400-e29b-41d4-a716-446655440000", 200, "", ""))
	if len(refs) != 2 {
		t.Fatalf("refs=%+v", refs)
	}
	if refs[0].collection != "documents" || refs[1].collection != "comments" {
		t.Fatalf("collections: %+v", refs)
	}
	// An ID as the first segment has no collection.
	refs = anchoredRefs(ex("alice", "GET", "http://lab/550e8400-e29b-41d4-a716-446655440000", 200, "", ""))
	if len(refs) != 1 || refs[0].collection != "/" {
		t.Fatalf("first-segment refs=%+v", refs)
	}
}
