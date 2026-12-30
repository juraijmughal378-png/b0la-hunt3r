package exposure

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane CF wave11 2026-12-30 second pass: ResponseSchema
// borrowed a lower-precedence schema (2xx/default) when the
// selected exact response declared no JSON schema, and a
// response-object $ref (#/components/responses/…) — the
// ordinary OpenAPI spelling — resolved to nothing, so the
// default (often error) schema judged the 2xx body instead.
func TestReview20261230bResponseRefAndNoBorrowing(t *testing.T) {
	jsonSchema := func(title string) map[string]any {
		return map[string]any{"content": map[string]any{
			"application/json": map[string]any{
				"schema": map[string]any{"type": "object", "title": title},
			},
		}}
	}
	mkSpec := func(responses map[string]any) map[string]any {
		return map[string]any{
			"paths": map[string]any{"/api/items": map[string]any{
				"get": map[string]any{"responses": responses},
			}},
			"components": map[string]any{"responses": map[string]any{
				"OK": jsonSchema("ref"),
			}},
		}
	}
	op := models.Operation{Method: "GET", Path: "/api/items"}

	refSpec := mkSpec(map[string]any{
		"200":     map[string]any{"$ref": "#/components/responses/OK"},
		"default": jsonSchema("default"),
	})
	if got := ResponseSchema(refSpec, op, 200); got == nil || got["title"] != "ref" {
		t.Errorf("response $ref = %v, want the referenced schema", got)
	}

	// Exact response present but declares no JSON schema:
	// declared-ness is unknown, not the default's schema.
	noJSON := mkSpec(map[string]any{
		"200": map[string]any{"content": map[string]any{
			"text/plain": map[string]any{
				"schema": map[string]any{"type": "string"},
			},
		}},
		"default": jsonSchema("default"),
	})
	if got := ResponseSchema(noJSON, op, 200); got != nil {
		t.Errorf("exact no-JSON response borrowed %v, want nil", got)
	}

	// Positive controls: absent exact still falls back, and
	// an exact JSON schema still wins.
	if got := ResponseSchema(mkSpec(map[string]any{
		"default": jsonSchema("default"),
	}), op, 200); got == nil || got["title"] != "default" {
		t.Errorf("default fallback = %v, want default", got)
	}
	if got := ResponseSchema(mkSpec(map[string]any{
		"200":     jsonSchema("exact"),
		"default": jsonSchema("default"),
	}), op, 200); got == nil || got["title"] != "exact" {
		t.Errorf("exact schema = %v, want exact", got)
	}
}
