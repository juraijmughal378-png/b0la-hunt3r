package depgraph

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: multi-parameter resolution, lookalike
// names/spellings, response $ref/media variants, envelope
// shapes, secret leakage, and cross-resource producer FPs.

// A consumer with two parameters is only resolved when every
// parameter is fed; feeding orgId alone must not hide the
// unfed postId from the unresolved list.
func TestH19MultiParamPartiallyFedStillUnresolved(t *testing.T) {
	partial := hardeningSpec(map[string]any{
		"/api/orgs": map[string]any{"post": hardeningOp("201", hardeningProps("orgId"))},
		"/api/orgs/{orgId}/posts/{postId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("title")),
		},
	})
	g := BuildDependencyGraph(partial)
	if len(g.Edges) != 1 {
		t.Fatalf("partial edges = %+v, want the orgId edge", g.Edges)
	}
	if len(g.Unresolved) != 1 || g.Unresolved[0].Path != "/api/orgs/{orgId}/posts/{postId}" {
		t.Fatalf("partial unresolved = %+v, want the consumer (postId unfed)", g.Unresolved)
	}

	full := hardeningSpec(map[string]any{
		"/api/orgs":               map[string]any{"post": hardeningOp("201", hardeningProps("orgId"))},
		"/api/orgs/{orgId}/posts": map[string]any{"post": hardeningOp("201", hardeningProps("postId"))},
		"/api/orgs/{orgId}/posts/{postId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("title")),
		},
	})
	g = BuildDependencyGraph(full)
	if len(g.Unresolved) != 0 {
		t.Fatalf("full unresolved = %+v, want none (both params fed)", g.Unresolved)
	}
	// Org producer feeds the nested create and the consumer's
	// orgId; the nested producer feeds postId.
	if len(g.Edges) != 3 {
		t.Fatalf("full edges = %+v, want 3", g.Edges)
	}
}

// Words ending in "id"/"guid" that name no identifier
// (asteroid, squid, languid, void) must not manufacture
// producers; identifier-suffixed and digit-suffixed id names
// (postIdentifier, postId2) are identifiers.
func TestH19LookalikeAndIdentifierNames(t *testing.T) {
	s := hardeningSpec(map[string]any{
		"/api/rocks":      map[string]any{"post": hardeningOp("200", hardeningProps("asteroid", "squid", "languid", "void", "humanoid"))},
		"/api/rocks/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("name"))},
		"/api/posts":      map[string]any{"post": hardeningOp("201", hardeningProps("postIdentifier"))},
		"/api/posts/{postId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("title")),
		},
		"/api/docs": map[string]any{"post": hardeningOp("201", hardeningProps("identifier"))},
		"/api/docs/{docId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("title")),
		},
		"/api/notes": map[string]any{"post": hardeningOp("201", hardeningProps("noteId2"))},
		"/api/notes/{noteId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("title")),
		},
	})
	g := BuildDependencyGraph(s)
	if len(g.Edges) != 3 {
		t.Fatalf("edges = %+v, want posts/docs/notes only", g.Edges)
	}
	if len(g.Unresolved) != 1 || g.Unresolved[0].Path != "/api/rocks/{id}" {
		t.Fatalf("unresolved = %+v, want only rocks", g.Unresolved)
	}
	if isIDLike("asteroid") || isIDLike("languid") || !isIDLike("postIdentifier") {
		t.Fatal("isIDLike lookalike/identifier classification wrong")
	}
}

// Lookalike spellings of the same collection/parameter/field
// (percent-encoded segment, fullwidth, zero-width, Cyrillic
// homoglyph) must still resolve instead of splitting.
func TestH19LookalikeSpellingsResolve(t *testing.T) {
	s := hardeningSpec(map[string]any{
		"/api/%70osts": map[string]any{"post": hardeningOp("201", hardeningProps("postId"))},
		"/api/posts/{pоstId}": map[string]any{ // Cyrillic о
			"get": hardeningOp("200", hardeningProps("title")),
		},
		"/api/po\u200bsts2": map[string]any{"post": hardeningOp("201", hardeningProps("post＿id"))},
		"/api/posts2/{ｐostId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("title")),
		},
	})
	g := BuildDependencyGraph(s)
	if len(g.Edges) != 2 || len(g.Unresolved) != 0 {
		t.Fatalf("edges=%+v unresolved=%+v, want both lookalike spellings fed", g.Edges, g.Unresolved)
	}
}

// Response $refs, union of JSON media representations, padded
// path keys, and duplicate method keys: producers must not be
// dropped or nondeterministically invented. A default error
// schema beside a bodyless 204 must not manufacture one.
func TestH19ResponseRefMediaAndKeyVariants(t *testing.T) {
	s := hardeningSpec(map[string]any{
		"/api/a": map[string]any{"post": map[string]any{"responses": map[string]any{
			"201": map[string]any{"$ref": "#/components/responses/Created"},
		}}},
		"/api/a/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		"/api/b": map[string]any{"post": map[string]any{"responses": map[string]any{
			"201": map[string]any{"content": map[string]any{
				"application/json":         map[string]any{"schema": hardeningProps("name")},
				"application/vnd.api+json": map[string]any{"schema": hardeningProps("id")},
			}},
		}}},
		"/api/b/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		" /api/c ":    map[string]any{"post": hardeningOp("201", hardeningProps("id"))},
		"/api/c/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		"/api/d": map[string]any{"post": map[string]any{"responses": map[string]any{
			"204":     map[string]any{"description": "no content"},
			"default": map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": hardeningProps("id")}}},
		}}},
		"/api/d/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		"/api/e": map[string]any{
			"post": hardeningOp("201", hardeningProps("name")),
			"POST": hardeningOp("201", hardeningProps("id")),
		},
		"/api/e/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
	})
	s["components"] = map[string]any{"responses": map[string]any{
		"Created": map[string]any{"content": map[string]any{
			"application/json": map[string]any{"schema": hardeningProps("id")},
		}},
	}}
	for i := 0; i < 30; i++ {
		g := BuildDependencyGraph(s)
		if len(g.Edges) != 3 {
			t.Fatalf("iteration %d edges = %+v, want a/b/c only", i, g.Edges)
		}
		if len(g.Unresolved) != 2 {
			t.Fatalf("iteration %d unresolved = %+v, want d/e", i, g.Unresolved)
		}
	}
}

// Envelope shapes: a list of envelopes ([*].data.id), a padded
// envelope name, and a Spring-style content page
// (content[*].id) are the produced object; a relation under
// them is not.
func TestH19EnvelopeShapes(t *testing.T) {
	listOfEnvelopes := map[string]any{"type": "array", "items": map[string]any{
		"type": "object", "properties": map[string]any{"data": hardeningProps("id")},
	}}
	padded := map[string]any{"type": "object", "properties": map[string]any{
		" data ": hardeningProps("id"),
	}}
	contentPage := map[string]any{"type": "object", "properties": map[string]any{
		"content":       map[string]any{"type": "array", "items": hardeningProps("id")},
		"totalElements": map[string]any{"type": "integer"},
	}}
	relation := map[string]any{"type": "object", "properties": map[string]any{
		"content": map[string]any{"type": "array", "items": map[string]any{
			"type": "object", "properties": map[string]any{"author": hardeningProps("id")},
		}},
	}}
	s := hardeningSpec(map[string]any{
		"/api/a":      map[string]any{"post": hardeningOp("200", listOfEnvelopes)},
		"/api/a/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		"/api/b":      map[string]any{"post": hardeningOp("200", padded)},
		"/api/b/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		"/api/c":      map[string]any{"post": hardeningOp("200", contentPage)},
		"/api/c/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		"/api/d":      map[string]any{"post": hardeningOp("200", relation)},
		"/api/d/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
	})
	g := BuildDependencyGraph(s)
	if len(g.Edges) != 3 || len(g.Unresolved) != 1 || g.Unresolved[0].Path != "/api/d/{id}" {
		t.Fatalf("edges=%+v unresolved=%+v, want a/b/c fed, d unresolved", g.Edges, g.Unresolved)
	}
}

// Secret-shaped spec material (token path segment, secret
// field name, secret operationId) must never ride into the
// returned graph, which the CLI prints verbatim.
func TestH19SecretMaterialNeverInGraph(t *testing.T) {
	secret := "sk-live-FAKESECRETVALUE123456"
	s := hardeningSpec(map[string]any{
		"/api/" + secret + "/posts": map[string]any{"post": map[string]any{
			"operationId": secret,
			"responses":   hardeningOp("201", hardeningProps(secret+"Id"))["responses"],
		}},
		"/api/" + secret + "/posts/{id}": map[string]any{
			"get": hardeningOp("200", hardeningProps("t")),
		},
		"/api/" + secret + "/orphans/{orphanId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("t")),
		},
	})
	g := BuildDependencyGraph(s)
	if len(g.Edges) != 1 || len(g.Unresolved) != 1 {
		t.Fatalf("edges=%+v unresolved=%+v, want 1/1", g.Edges, g.Unresolved)
	}
	rendered := fmt.Sprintf("%+v", g)
	if strings.Contains(rendered, secret) || strings.Contains(rendered, "FAKESECRETVALUE") {
		t.Fatalf("secret leaked into graph: %s", rendered)
	}
	fields := ProducerIDFields(s, models.Operation{Method: "POST", Path: "/api/" + secret + "/posts"})
	if fmt.Sprintf("%v", fields) != "" && strings.Contains(fmt.Sprintf("%v", fields), "FAKESECRETVALUE") {
		t.Fatalf("secret leaked into ProducerIDFields: %v", fields)
	}
}

// A sub-resource producer that itself requires the parameter
// (POST /posts/{postId}/comments returns a comment id) must
// not feed the parent consumer; a root-parameter consumer
// with no collection prefix is unresolved, not fed by any
// producer in the spec.
func TestH19CrossResourceAndRootParamFP(t *testing.T) {
	s := hardeningSpec(map[string]any{
		"/api/posts/{postId}/comments": map[string]any{
			"post": hardeningOp("201", hardeningProps("id")),
		},
		"/api/posts/{postId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("title")),
		},
		"/api/widgets": map[string]any{"post": hardeningOp("201", hardeningProps("widgetId"))},
		"/{widgetId}/export": map[string]any{
			"get": hardeningOp("200", hardeningProps("t")),
		},
		// The nested producer still feeds its own consumer.
		"/api/posts/{postId}/comments/{commentId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("body")),
		},
	})
	g := BuildDependencyGraph(s)
	for _, e := range g.Edges {
		if e.Consumer.Path == "/api/posts/{postId}" || e.Consumer.Path == "/{widgetId}/export" {
			t.Fatalf("cross-resource/root edge fabricated: %+v", e)
		}
	}
	unresolved := map[string]bool{}
	for _, op := range g.Unresolved {
		unresolved[op.Path] = true
	}
	if !unresolved["/api/posts/{postId}"] || !unresolved["/{widgetId}/export"] {
		t.Fatalf("unresolved = %+v, want parent + root consumers", g.Unresolved)
	}
	// comments/{commentId}: commentId fed by the nested
	// producer, postId still unfed -> stays unresolved.
	if !unresolved["/api/posts/{postId}/comments/{commentId}"] {
		t.Fatalf("unresolved = %+v, want nested consumer (postId unfed)", g.Unresolved)
	}
}
