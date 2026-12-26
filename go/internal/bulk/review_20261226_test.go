package bulk

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewSpec(t *testing.T) map[string]any {
	t.Helper()
	return parseSpec(t, `{"paths":{
		"/api/docs/batch":{"post":{"security":[],
			"requestBody":{"content":{"application/json":{"schema":
				{"type":"object","properties":{"document_ids":
					{"type":"array","items":{"type":"integer"}}}}}}},
			"responses":{"200":{}}}},
		"/api/docs/{id}":{"get":{"security":[{"bearerAuth":[]}],
			"responses":{"200":{}}}}
	}}`)
}

// Wave-6 review: a disguised spelling of the same identity beside
// its plain spelling fabricated per-item visibility (200 for
// alice, 403 for a lookalike alice read as a different caller).
func TestReviewIdentityTwinNotPerItemVisible(t *testing.T) {
	for _, twin := range []string{"ａlice", "alice\u200b", "𝐚lice", "alice extra"} {
		ops := Analyze(reviewSpec(t), []models.Exchange{
			ex("alice", "POST", "http://lab/api/docs/batch", 200, `{"document_ids":[1]}`),
			ex(twin, "POST", "http://lab/api/docs/batch", 403, `{"document_ids":[2]}`),
		})
		if len(ops) != 1 || ops[0].Visibility != VisibilityUnverifiable {
			t.Errorf("twin %q ops=%+v, want unverifiable", twin, ops)
		}
	}
	// Positive control: a genuinely different caller still counts.
	ops := Analyze(reviewSpec(t), []models.Exchange{
		ex("alice", "POST", "http://lab/api/docs/batch", 200, `{"document_ids":[1]}`),
		ex("bob", "POST", "http://lab/api/docs/batch", 403, `{"document_ids":[2]}`),
	})
	if len(ops) != 1 || ops[0].Visibility != VisibilityVisible {
		t.Fatalf("control ops=%+v, want visible", ops)
	}
}

// whsec_/npm_ secret segments and operationIds printed verbatim.
func TestReviewSecretPrefixesNotPrinted(t *testing.T) {
	for _, secret := range []string{
		"whsec_" + strings.Repeat("x", 24),
		"npm_" + strings.Repeat("x", 24),
	} {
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
			t.Errorf("secret %q printed: %+v detail %q", secret, ops[0].Operation, ops[0].Detail())
		}
	}
}

// Hand-built Detail claimed visibility its own counts refute.
func TestReviewHandBuiltDetailEvidenceGuards(t *testing.T) {
	base := BulkOp{
		Operation: models.Operation{Method: "POST", Path: "/api/docs/batch"},
		Shape:     ShapeIDsProperty, ItemKind: ItemIDScalars,
	}
	visible := base
	visible.Visibility = VisibilityVisible // Hits 0, no 207, no mixed
	if strings.Contains(visible.Detail(), "per-item outcomes are visible") {
		t.Errorf("unsupported visible claim: %q", visible.Detail())
	}
	unverifiable := base
	unverifiable.Visibility = VisibilityUnverifiable // Hits 0
	if strings.Contains(unverifiable.Detail(), "per-item outcomes are NOT visible") {
		t.Errorf("unexercised claimed unverifiable: %q", unverifiable.Detail())
	}
	// Positive controls: supported claims still print.
	supported := base
	supported.Visibility, supported.Hits, supported.Observed207 = VisibilityVisible, 2, true
	if !strings.Contains(supported.Detail(), "per-item outcomes are visible") {
		t.Errorf("supported visible suppressed: %q", supported.Detail())
	}
	supported.Visibility, supported.Observed207 = VisibilityUnverifiable, false
	if !strings.Contains(supported.Detail(), "per-item outcomes are NOT visible") {
		t.Errorf("supported unverifiable suppressed: %q", supported.Detail())
	}
}
