package depgraph

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func q2Spec(paths map[string]any) map[string]any {
	return map[string]any{"paths": paths}
}

func q2Op(props map[string]any) map[string]any {
	return map[string]any{"responses": map[string]any{"200": map[string]any{
		"content": map[string]any{"application/json": map[string]any{
			"schema": map[string]any{"type": "object", "properties": props}}}}}}
}

// Q2 2026-12-29: a secret-shaped literal glued to a path
// parameter (sk-…-{postId}) printed verbatim in the
// returned graph, as did a credential name:value segment
// (password:…); the segment-with-parameter branch skipped
// the redaction every other segment gets.
func TestQ2SecretLiteralBesideParamRedacted(t *testing.T) {
	secret := "sk-" + "abcdefghijklmnopqrstuvwx"
	g := BuildDependencyGraph(q2Spec(map[string]any{
		"/api/" + secret + "-{postId}": map[string]any{
			"get": q2Op(map[string]any{"id": map[string]any{"type": "string"}})},
		"/api/password:hunter2value/{postId}": map[string]any{
			"get": q2Op(map[string]any{"id": map[string]any{"type": "string"}})},
	}))
	if len(g.Unresolved) != 2 {
		t.Fatalf("unresolved = %+v, want both consumers", g.Unresolved)
	}
	for _, op := range g.Unresolved {
		if strings.Contains(op.Path, secret) || strings.Contains(op.Path, "hunter2value") {
			t.Errorf("secret leaked in path %q", op.Path)
		}
		if !strings.Contains(op.Path, "{postId}") {
			t.Errorf("parameter lost in path %q", op.Path)
		}
	}
	// Positive control: an ordinary partial segment is
	// unchanged.
	op := displayOperation(models.Operation{Method: "GET", Path: "/api/file-{postId}.json", OperationID: "getPost"})
	if op.Path != "/api/file-{postId}.json" {
		t.Errorf("control path = %q, want unchanged", op.Path)
	}
}

// Q2 2026-12-29: non-identifier words ending in "id"
// were only rejected bare (valid, paid); prefixed forms
// (isValid, amountPaid) manufactured producers feeding a
// bare {id} consumer — false resolved coverage.
func TestQ2PrefixedNonIDWordsNotProducers(t *testing.T) {
	op := models.Operation{Method: "POST", Path: "/posts"}
	for name, props := range map[string]map[string]any{
		"isValid untyped": {"isValid": map[string]any{}},
		"amountPaid":      {"amountPaid": map[string]any{"type": "number"}},
		"dataGrid":        {"dataGrid": map[string]any{"type": "object"}},
		"rockSolid":       {"rockSolid": map[string]any{"type": "string"}},
	} {
		spec := q2Spec(map[string]any{"/posts": map[string]any{"post": q2Op(props)}})
		if fields := ProducerIDFields(spec, op); len(fields) != 0 {
			t.Errorf("%s: fields = %v, want none", name, fields)
		}
	}
	// Positive controls: real id fields, including one
	// whose stem is a non-id word (validId, gridId).
	for _, field := range []string{"postId", "validId", "gridId", "userid"} {
		spec := q2Spec(map[string]any{"/posts": map[string]any{
			"post": q2Op(map[string]any{field: map[string]any{"type": "string"}})}})
		if fields := ProducerIDFields(spec, op); !fields[field] {
			t.Errorf("field %s: fields = %v, want producer", field, fields)
		}
	}
}
