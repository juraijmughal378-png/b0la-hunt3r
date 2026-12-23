package coverage

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane P (2026-12-23): template specificity must not be decided
// by parameter-name length. /users/{id} and /{resource}/me both
// match /users/me with one parameter each; the literal first
// segment is the more specific route, whichever order the
// inventory lists them in.
func TestLanePSpecificityLiteralSegmentBeatsLongParamName(t *testing.T) {
	byID := models.Operation{Method: "GET", Path: "/users/{id}", OperationID: "userById"}
	me := models.Operation{Method: "GET", Path: "/{resource}/me", OperationID: "resourceMe"}
	for _, ops := range [][]models.Operation{{byID, me}, {me, byID}} {
		op := OperationForURL(ops, "GET", "http://lab.test/users/me")
		if op == nil || op.OperationID != "userById" {
			t.Fatalf("ops=%+v matched %+v, want userById", ops, op)
		}
	}
	// Same shape, literal in the second segment.
	api := models.Operation{Method: "GET", Path: "/api/{id}", OperationID: "apiById"}
	users := models.Operation{Method: "GET", Path: "/{tenant}/users", OperationID: "tenantUsers"}
	if op := OperationForURL([]models.Operation{users, api}, "GET",
		"http://lab.test/api/users"); op == nil || op.OperationID != "apiById" {
		t.Fatalf("matched %+v, want apiById", op)
	}
	// Fewer parameters still wins over an earlier literal:
	// /{r}/b/c (1 param) beats /a/{x}/{y} (2 params).
	fewer := models.Operation{Method: "GET", Path: "/{r}/b/c", OperationID: "fewer"}
	more := models.Operation{Method: "GET", Path: "/a/{x}/{y}", OperationID: "more"}
	if op := OperationForURL([]models.Operation{more, fewer}, "GET",
		"http://lab.test/a/b/c"); op == nil || op.OperationID != "fewer" {
		t.Fatalf("matched %+v, want fewer", op)
	}
}

// A template segment that is not valid percent-encoding is a
// literal segment containing those characters: it matches the
// encoded spelling of itself, so it is inventoried, not
// dropped as unmatchable.
func TestLanePInvalidPercentTemplateMatchesEncodedSpelling(t *testing.T) {
	ops := SpecOperations(map[string]any{"paths": map[string]any{
		"/users/%zz": map[string]any{"get": map[string]any{"operationId": "pct"}},
	}})
	if len(ops) != 1 {
		t.Fatalf("ops=%+v, want the literal-percent operation", ops)
	}
	if op := OperationForURL(ops, "GET", "http://lab.test/users/%25zz"); op == nil ||
		op.OperationID != "pct" {
		t.Fatalf("encoded spelling matched %+v, want pct", op)
	}
}
