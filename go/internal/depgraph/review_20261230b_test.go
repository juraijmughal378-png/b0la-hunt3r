package depgraph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
)

// Review 2026-12-30 second pass: a YAML spec writes
// response status codes unquoted (201:), which yaml.v3
// decodes with integer keys. The producer must still be
// found, exactly as with the quoted "201": spelling
// (positive control, /notes).
func TestReview20261230YAMLUnquotedStatusProducer(t *testing.T) {
	specText := `
openapi: 3.0.0
paths:
  /posts:
    post:
      responses:
        201:
          content:
            application/json:
              schema:
                type: object
                properties:
                  id: {type: integer}
  /posts/{postId}:
    get:
      responses:
        200: {description: ok}
  /notes:
    post:
      responses:
        "201":
          content:
            application/json:
              schema:
                type: object
                properties:
                  id: {type: integer}
  /notes/{noteId}:
    get:
      responses:
        "200": {description: ok}
`
	path := filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(path, []byte(specText), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, err := coverage.LoadSpec(path)
	if err != nil {
		t.Fatalf("LoadSpec: %v", err)
	}
	graph := BuildDependencyGraph(spec)
	consumers := map[string]bool{}
	for _, edge := range graph.Edges {
		consumers[edge.Consumer.Path] = true
	}
	if !consumers["/notes/{noteId}"] {
		t.Errorf("positive control missing: quoted-status producer gave no edge; edges=%+v unresolved=%+v",
			graph.Edges, graph.Unresolved)
	}
	if !consumers["/posts/{postId}"] {
		t.Errorf("unquoted YAML status producer gave no edge; edges=%+v unresolved=%+v",
			graph.Edges, graph.Unresolved)
	}
	for _, op := range graph.Unresolved {
		if op.Path == "/posts/{postId}" {
			t.Errorf("unquoted YAML status consumer left unresolved: %+v", graph.Unresolved)
		}
	}

	// 201 beside "201" is one ambiguous declaration, not
	// two: it must be refused, not silently merged.
	colliding := `
openapi: 3.0.0
paths:
  /posts:
    post:
      responses:
        201: {description: a}
        "201": {description: b}
`
	if err := os.WriteFile(path, []byte(colliding), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := coverage.LoadSpec(path); err == nil {
		t.Errorf("LoadSpec accepted colliding 201/\"201\" response keys")
	}
}
