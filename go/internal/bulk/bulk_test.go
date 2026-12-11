package bulk

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func parseSpec(t *testing.T, text string) map[string]any {
	t.Helper()
	var spec map[string]any
	if err := json.Unmarshal([]byte(text), &spec); err != nil {
		t.Fatalf("spec does not parse: %v", err)
	}
	return spec
}

func ex(identity, method, url string, status int, reqBody string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   reqBody,
		ResponseBody:  "{}",
	}
}

const baseSpec = `{
  "openapi": "3.0.0",
  "info": {"title": "t", "version": "1"},
  "paths": {
    "/api/documents/batch": {
      "post": {
        "operationId": "batchDocuments",
        "security": [],
        "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"document_ids": {"type": "array", "items": {"type": "integer"}}}}}}},
        "responses": {"200": {"description": "ok"}, "207": {"description": "multi-status"}}
      }
    },
    "/api/documents/{id}": {
      "get": {
        "operationId": "getDocument",
        "security": [{"bearerAuth": []}],
        "responses": {"200": {"description": "ok"}}
      }
    },
    "/api/orders/bulk-update": {
      "put": {
        "operationId": "bulkUpdateOrders",
        "security": [{"bearerAuth": []}],
        "requestBody": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "object", "properties": {"id": {"type": "integer"}}}}}}},
        "responses": {"200": {"description": "ok"}}
      }
    },
    "/api/orders/{id}": {
      "get": {
        "operationId": "getOrder",
        "security": [{"bearerAuth": []}],
        "responses": {"200": {"description": "ok"}}
      }
    },
    "/api/notes": {
      "post": {
        "operationId": "createNote",
        "security": [{"bearerAuth": []}],
        "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"title": {"type": "string"}}}}}},
        "responses": {"201": {"description": "created"}}
      }
    }
  },
  "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}}
}`

func TestArrayBodyDetected(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	got := Analyze(spec, nil)
	var found *BulkOp
	for i := range got {
		if got[i].Operation.Path == "/api/orders/bulk-update" {
			found = &got[i]
		}
	}
	if found == nil {
		t.Fatalf("bulk ops = %+v, want the array-body op", got)
	}
	if found.Shape != ShapeArrayBody || found.ItemKind != ItemIDObjects {
		t.Fatalf("Shape/ItemKind = %q/%q, want array-body/id-objects", found.Shape, found.ItemKind)
	}
}

func TestIDsPropertyDetected(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	got := Analyze(spec, nil)
	var found *BulkOp
	for i := range got {
		if got[i].Operation.Path == "/api/documents/batch" {
			found = &got[i]
		}
	}
	if found == nil {
		t.Fatalf("bulk ops = %+v, want the ids-property op", got)
	}
	if found.Shape != ShapeIDsProperty || found.ItemKind != ItemIDScalars {
		t.Fatalf("Shape/ItemKind = %q/%q, want ids-property/id-scalars", found.Shape, found.ItemKind)
	}
}

// TestPlainBodyNotBulk: an operation whose body is a plain
// object with no ID array is not a bulk operation.
func TestPlainBodyNotBulk(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	for _, b := range Analyze(spec, nil) {
		if b.Operation.Path == "/api/notes" {
			t.Fatalf("plain-body op reported as bulk: %+v", b)
		}
	}
}

// TestGetNeverBulk: the method filter is POST/PUT/PATCH only.
func TestGetNeverBulk(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {"/api/documents/batch": {
	    "get": {"responses": {"200": {"description": "ok"}},
	      "requestBody": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "integer"}}}}}}
	  }}
	}`)
	if got := Analyze(spec, nil); len(got) != 0 {
		t.Fatalf("GET reported as bulk: %+v", got)
	}
}

// TestRefResolved: a requestBody schema behind a
// #/components/schemas $ref is followed.
func TestRefResolved(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {"/api/documents/batch": {
	    "post": {"responses": {"200": {"description": "ok"}},
	      "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/BatchRequest"}}}}}
	  }},
	  "components": {"schemas": {"BatchRequest": {"type": "object", "properties": {"ids": {"type": "array", "items": {"type": "string"}}}}}}
	}`)
	got := Analyze(spec, nil)
	if len(got) != 1 || got[0].Shape != ShapeIDsProperty || got[0].ItemKind != ItemIDScalars {
		t.Fatalf("bulk ops = %+v, want one ids-property/id-scalars op via $ref", got)
	}
}

func TestSiblingFound(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	got := Analyze(spec, nil)
	for _, b := range got {
		if b.Operation.Path == "/api/documents/batch" {
			if b.Sibling == nil || b.Sibling.Path != "/api/documents/{id}" {
				t.Fatalf("Sibling = %+v, want GET /api/documents/{id}", b.Sibling)
			}
		}
	}
}

func TestNoSibling(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {"/api/reports/batch": {
	    "post": {"responses": {"200": {"description": "ok"}},
	      "requestBody": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "integer"}}}}}}
	  }}
	}`)
	got := Analyze(spec, nil)
	if len(got) != 1 || got[0].AuthVerdict != AuthNoSibling {
		t.Fatalf("bulk ops = %+v, want one op with no_single_sibling", got)
	}
}

func TestAuthWeaker(t *testing.T) {
	// The batch op is explicitly public (security: []) while
	// its sibling requires bearer auth.
	spec := parseSpec(t, baseSpec)
	for _, b := range Analyze(spec, nil) {
		if b.Operation.Path == "/api/documents/batch" && b.AuthVerdict != AuthWeaker {
			t.Fatalf("AuthVerdict = %q, want %q", b.AuthVerdict, AuthWeaker)
		}
	}
}

func TestAuthMatches(t *testing.T) {
	// The bulk-update op and its sibling both require the
	// same bearer scheme.
	spec := parseSpec(t, baseSpec)
	for _, b := range Analyze(spec, nil) {
		if b.Operation.Path == "/api/orders/bulk-update" && b.AuthVerdict != AuthMatches {
			t.Fatalf("AuthVerdict = %q, want %q", b.AuthVerdict, AuthMatches)
		}
	}
}

func TestAuthStronger(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {
	    "/api/documents/batch": {
	      "post": {"security": [{"bearerAuth": []}],
	        "requestBody": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "integer"}}}}},
	        "responses": {"200": {"description": "ok"}}}
	    },
	    "/api/documents/{id}": {
	      "get": {"security": [],
	        "responses": {"200": {"description": "ok"}}}
	    }
	  },
	  "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}}
	}`)
	got := Analyze(spec, nil)
	if len(got) != 1 || got[0].AuthVerdict != AuthStronger {
		t.Fatalf("bulk ops = %+v, want one op with auth_stronger_than_single", got)
	}
}

func TestDeclared207Visible(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	exchanges := []models.Exchange{
		ex("alice", "POST", "http://127.0.0.1:3000/api/documents/batch", 200, `{"document_ids": [1, 2]}`),
	}
	for _, b := range Analyze(spec, exchanges) {
		if b.Operation.Path == "/api/documents/batch" {
			if !b.Declared207 || b.Visibility != VisibilityVisible {
				t.Fatalf("Declared207=%v Visibility=%q, want true/%q", b.Declared207, b.Visibility, VisibilityVisible)
			}
		}
	}
}

func TestObserved207Visible(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	exchanges := []models.Exchange{
		ex("alice", "PUT", "http://127.0.0.1:3000/api/orders/bulk-update", 207, `{"items": [{"id": 1}]}`),
	}
	for _, b := range Analyze(spec, exchanges) {
		if b.Operation.Path == "/api/orders/bulk-update" {
			if !b.Observed207 || b.Visibility != VisibilityVisible {
				t.Fatalf("Observed207=%v Visibility=%q, want true/%q", b.Observed207, b.Visibility, VisibilityVisible)
			}
		}
	}
}

func TestMixedStatusesVisible(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	exchanges := []models.Exchange{
		ex("alice", "PUT", "http://127.0.0.1:3000/api/orders/bulk-update", 200, `{"items": [{"id": 1}]}`),
		ex("bob", "PUT", "http://127.0.0.1:3000/api/orders/bulk-update", 403, `{"items": [{"id": 2}]}`),
	}
	for _, b := range Analyze(spec, exchanges) {
		if b.Operation.Path == "/api/orders/bulk-update" {
			if !b.MixedStatuses || b.Visibility != VisibilityVisible {
				t.Fatalf("MixedStatuses=%v Visibility=%q, want true/%q", b.MixedStatuses, b.Visibility, VisibilityVisible)
			}
		}
	}
}

func TestUnverifiable(t *testing.T) {
	// All 200s, no 207 declared or observed, no mixed
	// statuses: the per-item decisions are invisible.
	spec := parseSpec(t, baseSpec)
	exchanges := []models.Exchange{
		ex("alice", "PUT", "http://127.0.0.1:3000/api/orders/bulk-update", 200, `{"items": [{"id": 1}, {"id": 2}]}`),
	}
	for _, b := range Analyze(spec, exchanges) {
		if b.Operation.Path == "/api/orders/bulk-update" && b.Visibility != VisibilityUnverifiable {
			t.Fatalf("Visibility = %q, want %q", b.Visibility, VisibilityUnverifiable)
		}
	}
}

func TestUnexercised(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	for _, b := range Analyze(spec, nil) {
		if b.Operation.Path == "/api/documents/batch" {
			if b.Hits != 0 || b.Visibility != VisibilityUnexercised {
				t.Fatalf("Hits=%d Visibility=%q, want 0/%q", b.Hits, b.Visibility, VisibilityUnexercised)
			}
		}
	}
}

func TestMaxBatch(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	exchanges := []models.Exchange{
		ex("alice", "POST", "http://127.0.0.1:3000/api/documents/batch", 200, `{"document_ids": [1, 2]}`),
		ex("alice", "POST", "http://127.0.0.1:3000/api/documents/batch", 200, `{"document_ids": [1, 2, 3, 4, 5]}`),
	}
	for _, b := range Analyze(spec, exchanges) {
		if b.Operation.Path == "/api/documents/batch" && b.MaxBatch != 5 {
			t.Fatalf("MaxBatch = %d, want 5", b.MaxBatch)
		}
	}
}

func TestEmptySpec(t *testing.T) {
	if got := Analyze(map[string]any{"paths": map[string]any{}}, nil); len(got) != 0 {
		t.Fatalf("empty spec reported %d bulk ops, want 0", len(got))
	}
}

// TestDetailSentences: Detail() names the operation, the shape,
// the auth comparison and the visibility verdict.
func TestDetailSentences(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	exchanges := []models.Exchange{
		ex("alice", "POST", "http://127.0.0.1:3000/api/documents/batch", 207, `{"document_ids": [1, 2, 3]}`),
	}
	for _, b := range Analyze(spec, exchanges) {
		if b.Operation.Path != "/api/documents/batch" {
			continue
		}
		d := b.Detail()
		for _, want := range []string{"POST /api/documents/batch", "ids-property", "WEAKER", "per-item outcomes are visible"} {
			if !strings.Contains(d, want) {
				t.Fatalf("Detail() missing %q:\n%s", want, d)
			}
		}
	}
}

func BenchmarkAnalyze(b *testing.B) {
	var spec map[string]any
	if err := json.Unmarshal([]byte(baseSpec), &spec); err != nil {
		b.Fatalf("spec does not parse: %v", err)
	}
	exchanges := []models.Exchange{}
	for i := 0; i < 200; i++ {
		exchanges = append(exchanges,
			ex("alice", "POST", "http://127.0.0.1:3000/api/documents/batch", 200, `{"document_ids": [1, 2, 3]}`),
			ex("alice", "PUT", "http://127.0.0.1:3000/api/orders/bulk-update", 200, `{"items": [{"id": 1}]}`),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(spec, exchanges)
	}
}

// TestDetailCoversAuthAndVisibilityShapes: Detail must
// name the auth comparison and the per-item visibility
// for every shape Analyze can produce.
func TestDetailCoversAuthAndVisibilityShapes(t *testing.T) {
	ops := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "POST", "http://lab/api/documents/batch", 207, `{"document_ids":[1,2]}`),
	})
	byPath := map[string]BulkOp{}
	for _, op := range ops {
		byPath[op.Operation.Path] = op
	}
	weaker := byPath["/api/documents/batch"].Detail()
	if !strings.Contains(weaker, "WEAKER authentication") ||
		!strings.Contains(weaker, "per-item outcomes are visible") {
		t.Fatalf("weaker detail: %s", weaker)
	}
	matches := byPath["/api/orders/bulk-update"].Detail()
	if !strings.Contains(matches, "same authentication") ||
		!strings.Contains(matches, "no recording exercised") {
		t.Fatalf("matches detail: %s", matches)
	}
	// Stronger than sibling + unverifiable visibility:
	// bulk route authenticated, sibling open, exercised
	// with a single uniform status and no 207.
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {
	    "/api/things/batch": {"post": {
	      "security": [{"bearerAuth": []}],
	      "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"ids": {"type": "array", "items": {"type": "integer"}}}}}}},
	      "responses": {"200": {"description": "ok"}}}},
	    "/api/things/{id}": {"get": {
	      "security": [], "responses": {"200": {"description": "ok"}}}},
	    "/api/orphans/batch": {"post": {
	      "security": [{"bearerAuth": []}],
	      "requestBody": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "string"}}}}},
	      "responses": {"200": {"description": "ok"}}}}
	  },
	  "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}}
	}`)
	ops = Analyze(spec, []models.Exchange{
		ex("alice", "POST", "http://lab/api/things/batch", 200, `{"ids":[1,2]}`),
	})
	byPath = map[string]BulkOp{}
	for _, op := range ops {
		byPath[op.Operation.Path] = op
	}
	stronger := byPath["/api/things/batch"].Detail()
	if !strings.Contains(stronger, "stronger authentication") ||
		!strings.Contains(stronger, "NOT visible") {
		t.Fatalf("stronger detail: %s", stronger)
	}
	orphan := byPath["/api/orphans/batch"].Detail()
	if !strings.Contains(orphan, "no single-item sibling") {
		t.Fatalf("orphan detail: %s", orphan)
	}
}
