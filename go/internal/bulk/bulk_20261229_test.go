package bulk

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: an ids array nested inside an array-of-objects
// wrapper ({"requests":[{"ids":[...]}]}) was counted by the
// recordings half (batchSize walks nested arrays) but the
// spec half never inventoried the operation: idsPropertyKind
// recursed into nested wrapper objects only, not into the
// items of an array property, so the batch route evaded the
// inventory entirely.
func TestBulk20261229IDsInsideArrayWrapperInventoried(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0",
	  "info": {"title": "t", "version": "1"},
	  "paths": {
	    "/api/documents/batch": {
	      "post": {
	        "operationId": "batchDocuments",
	        "requestBody": {"content": {"application/json": {"schema": {
	          "type": "object",
	          "properties": {"requests": {"type": "array", "items": {
	            "type": "object",
	            "properties": {"document_ids": {"type": "array", "items": {"type": "integer"}}}
	          }}}
	        }}}},
	        "responses": {"200": {"description": "ok"}}
	      }
	    },
	    "/api/documents/{id}": {
	      "get": {"operationId": "getDocument", "responses": {"200": {"description": "ok"}}}
	    }
	  }
	}`)
	// Recorded batch with runtime-generated fake IDs.
	ids := make([]string, 0, 4)
	for i := 1; i <= 4; i++ {
		ids = append(ids, fmt.Sprintf("%d", 1000+i))
	}
	exchanges := []models.Exchange{
		ex("alice", "POST", "https://api.example.test/api/documents/batch", 200,
			`{"requests":[{"document_ids":[`+strings.Join(ids, ",")+`]}]}`),
	}
	ops := Analyze(spec, exchanges)
	if len(ops) != 1 || ops[0].Operation.Path != "/api/documents/batch" {
		t.Fatalf("ops=%+v, want the array-wrapped ids operation inventoried", ops)
	}
	if ops[0].Shape != ShapeIDsProperty || ops[0].ItemKind != ItemIDScalars {
		t.Fatalf("shape/kind=%q/%q, want ids-property/id-scalars", ops[0].Shape, ops[0].ItemKind)
	}
	if ops[0].MaxBatch != 4 {
		t.Fatalf("MaxBatch=%d, want 4 (recordings half already counted it)", ops[0].MaxBatch)
	}

	// Benign control: an array wrapper carrying a plain
	// scalar array under a non-ids name is not a batch.
	benign := parseSpec(t, `{
	  "openapi": "3.0.0",
	  "info": {"title": "t", "version": "1"},
	  "paths": {
	    "/api/notes/import": {
	      "post": {
	        "operationId": "importNotes",
	        "requestBody": {"content": {"application/json": {"schema": {
	          "type": "object",
	          "properties": {"requests": {"type": "array", "items": {
	            "type": "object",
	            "properties": {"tags": {"type": "array", "items": {"type": "string"}}}
	          }}}
	        }}}},
	        "responses": {"200": {"description": "ok"}}
	      }
	    }
	  }
	}`)
	if ops := Analyze(benign, nil); len(ops) != 0 {
		t.Fatalf("benign array wrapper reported as bulk: %+v", ops)
	}

	// Positive control: the plain ids-property shape still
	// inventories exactly as before.
	if ops := Analyze(parseSpec(t, baseSpec), nil); len(ops) != 2 {
		t.Fatalf("base spec ops=%+v, want 2 bulk operations", ops)
	}
}
