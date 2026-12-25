package bulk

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5 Lane Z (2026-12-25): a 200 beside a whole-request
// failure (401/403/405/429) for the same identity was
// reported partial_success_visible, overclaiming per-item
// visibility — an expired token then a login, a rate
// limit, or a method refusal shows no per-item decision.
// MixedStatuses stays literal. An auth refusal of a
// different identity than one that succeeded still counts
// (the pinned TestMixedStatusesVisible shape).
func TestWave5ZWholeRequestFailureNotPerItemVisible(t *testing.T) {
	spec := parseSpec(t, `{"paths":{
		"/api/docs/batch":{"post":{"security":[],
			"requestBody":{"content":{"application/json":{"schema":
				{"type":"object","properties":{"document_ids":
					{"type":"array","items":{"type":"integer"}}}}}}},
			"responses":{"200":{}}}},
		"/api/docs/{id}":{"get":{"security":[{"bearerAuth":[]}],
			"responses":{"200":{}}}}
	}}`)
	for _, status := range []int{401, 403, 405, 429} {
		ops := Analyze(spec, []models.Exchange{
			ex("alice", "POST", "http://lab/api/docs/batch", 200, `{"document_ids":[1]}`),
			ex("alice", "POST", "http://lab/api/docs/batch", status, `{"document_ids":[2]}`),
		})
		if len(ops) != 1 {
			t.Fatalf("status %d: ops=%+v", status, ops)
		}
		if ops[0].Visibility != VisibilityUnverifiable {
			t.Fatalf("200+%d visibility=%q, want %q (detail %q)",
				status, ops[0].Visibility, VisibilityUnverifiable, ops[0].Detail())
		}
		if !ops[0].MixedStatuses {
			t.Fatalf("200+%d MixedStatuses=false, want literal true", status)
		}
	}
	// A per-item-shaped failure still shows visibility.
	ops := Analyze(spec, []models.Exchange{
		ex("alice", "POST", "http://lab/api/docs/batch", 200, `{"document_ids":[1]}`),
		ex("alice", "POST", "http://lab/api/docs/batch", 404, `{"document_ids":[2]}`),
	})
	if len(ops) != 1 || ops[0].Visibility != VisibilityVisible {
		t.Fatalf("200+404 ops=%+v, want visible", ops)
	}
	// An auth refusal of a different identity still shows
	// an authorisation decision differing by caller.
	ops = Analyze(spec, []models.Exchange{
		ex("alice", "POST", "http://lab/api/docs/batch", 200, `{"document_ids":[1]}`),
		ex("bob", "POST", "http://lab/api/docs/batch", 403, `{"document_ids":[2]}`),
	})
	if len(ops) != 1 || ops[0].Visibility != VisibilityVisible {
		t.Fatalf("alice 200 + bob 403 ops=%+v, want visible", ops)
	}
}

// Wave5 Lane Z: an AKIA key ID as a spec path segment (or
// operationId) printed verbatim on the returned BulkOp
// and in Detail.
func TestWave5ZSecretSegmentNotPrinted(t *testing.T) {
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	spec := parseSpec(t, `{"paths":{"/api/`+secret+`/batch":{"post":{
		"operationId":"`+secret+`","security":[],
		"requestBody":{"content":{"application/json":{"schema":
			{"type":"object","properties":{"ids":
				{"type":"array","items":{"type":"integer"}}}}}}},
		"responses":{"200":{}}}}}}`)
	ops := Analyze(spec, nil)
	if len(ops) != 1 {
		t.Fatalf("ops=%+v", ops)
	}
	if strings.Contains(ops[0].Operation.Path, secret) ||
		strings.Contains(ops[0].Operation.OperationID, secret) ||
		strings.Contains(ops[0].Detail(), secret) {
		t.Fatalf("secret leaked: %+v detail=%q", ops[0].Operation, ops[0].Detail())
	}
}
