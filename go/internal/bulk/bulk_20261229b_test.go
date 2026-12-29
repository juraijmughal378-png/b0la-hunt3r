package bulk

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass (vocabulary): an ids array named for
// the ID type — document_uuids / documentUuids / guids — is
// the same batch shape as document_ids, but isIDsName knew
// only the id spellings, so the operation evaded the spec
// inventory and the recorded batch measured zero.
func TestBulk20261229bUUIDNamedIDsArray(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0",
	  "info": {"title": "t", "version": "1"},
	  "paths": {
	    "/api/documents/batch": {
	      "post": {
	        "operationId": "batchDocuments",
	        "requestBody": {"content": {"application/json": {"schema": {
	          "type": "object",
	          "properties": {"document_uuids": {"type": "array", "items": {"type": "string", "format": "uuid"}}}
	        }}}},
	        "responses": {"200": {"description": "ok"}}
	      }
	    },
	    "/api/documents/{id}": {
	      "get": {"operationId": "getDocument", "responses": {"200": {"description": "ok"}}}
	    }
	  }
	}`)
	// Recorded batch with runtime-generated fake UUID-shaped IDs.
	ids := make([]string, 0, 4)
	for i := 1; i <= 4; i++ {
		ids = append(ids, fmt.Sprintf("%q", fmt.Sprintf("00000000-0000-4000-8000-%012d", i)))
	}
	ops := Analyze(spec, []models.Exchange{
		ex("alice", "POST", "https://api.example.test/api/documents/batch", 200,
			`{"document_uuids":[`+strings.Join(ids, ",")+`]}`),
	})
	if len(ops) != 1 || ops[0].Shape != ShapeIDsProperty || ops[0].MaxBatch != 4 {
		t.Fatalf("ops=%+v, want uuid-named ids operation with MaxBatch 4", ops)
	}
	// Positive control: the plain ids spelling still inventories.
	if ops := Analyze(parseSpec(t, baseSpec), nil); len(ops) != 2 {
		t.Fatalf("base spec ops=%+v, want 2 bulk operations", ops)
	}
	// Benign control: a scalar uuid property and a plain
	// string array under a non-ids name are not a batch.
	benign := parseSpec(t, `{
	  "openapi": "3.0.0",
	  "info": {"title": "t", "version": "1"},
	  "paths": {
	    "/api/notes/import": {
	      "post": {
	        "operationId": "importNotes",
	        "requestBody": {"content": {"application/json": {"schema": {
	          "type": "object",
	          "properties": {
	            "document_uuid": {"type": "string", "format": "uuid"},
	            "tags": {"type": "array", "items": {"type": "string"}}
	          }
	        }}}},
	        "responses": {"200": {"description": "ok"}}
	      }
	    }
	  }
	}`)
	if ops := Analyze(benign, nil); len(ops) != 0 {
		t.Fatalf("benign uuid/tag shapes reported as bulk: %+v", ops)
	}
}
