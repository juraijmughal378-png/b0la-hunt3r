package depgraph

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 38: guid-suffixed fields, lookalike words,
// padded/case-variant names, envelope chains, and spec
// spellings (2XX, vendor JSON media types) that must not
// silently drop a producer.

// postGuid/docGUID are id fields exactly like postId/postUuid:
// a bare guid counts, so the suffixed form must too, and it
// feeds both {postGuid} and a bare {guid} parameter.
func TestWave38GuidSuffixedFields(t *testing.T) {
	s := hardeningSpec(map[string]any{
		"/api/posts":            map[string]any{"post": hardeningOp("201", hardeningProps("postGuid", "title"))},
		"/api/posts/{postGuid}": map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
		"/api/docs":             map[string]any{"post": hardeningOp("200", hardeningProps("docGUID"))},
		"/api/docs/{guid}":      map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
	})
	g := BuildDependencyGraph(s)
	if len(g.Edges) != 2 || len(g.Unresolved) != 0 {
		t.Fatalf("edges=%+v unresolved=%+v, want 2/0", g.Edges, g.Unresolved)
	}
	if !isIDLike("postGuid") || !paramMatches("postGuid", "guid") || !paramMatches("guid", "postGuid") {
		t.Fatal("guid-suffixed name not id-like / not matching")
	}
}

// Words ending in the letters "id" that name no identifier
// (covid, stupid, pyramid, plasmid) must not manufacture
// producers, while real concatenated ids still count.
func TestWave38LookalikeIDWordsQuiet(t *testing.T) {
	s := hardeningSpec(map[string]any{
		"/api/stats":          map[string]any{"post": hardeningOp("200", hardeningProps("covid", "stupid", "pyramid", "plasmid", "orchid"))},
		"/api/stats/{id}":     map[string]any{"get": hardeningOp("200", hardeningProps("covid"))},
		"/api/teams":          map[string]any{"post": hardeningOp("200", hardeningProps("teamid"))},
		"/api/teams/{teamId}": map[string]any{"get": hardeningOp("200", hardeningProps("name"))},
	})
	g := BuildDependencyGraph(s)
	if len(g.Edges) != 1 || g.Edges[0].Consumer.Path != "/api/teams/{teamId}" {
		t.Fatalf("edges = %+v, want only teams", g.Edges)
	}
	if len(g.Unresolved) != 1 || g.Unresolved[0].Path != "/api/stats/{id}" {
		t.Fatalf("unresolved = %+v, want stats", g.Unresolved)
	}
}

// Padded and case/separator-variant spellings of the same name
// match; duplicate case-variant fields resolve deterministically.
func TestWave38PaddedAndCaseVariantNames(t *testing.T) {
	if !paramMatches(" postId ", "POST_ID") || !paramMatches("post-id", " postId\n") {
		t.Fatal("padded/case-variant param/field must match")
	}
	s := hardeningSpec(map[string]any{
		"/api/posts":            map[string]any{"post": hardeningOp("200", hardeningProps("postId", "POSTID"))},
		"/api/posts/{postId}":   map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
		"/api/notes":            map[string]any{"post": hardeningOp("200", hardeningProps(" noteId "))},
		"/api/notes/{ noteId }": map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
	})
	for i := 0; i < 30; i++ {
		g := BuildDependencyGraph(s)
		if len(g.Edges) != 2 {
			t.Fatalf("iteration %d edges = %+v, want 2", i, g.Edges)
		}
	}
}

// Envelope chains (data.items[*].id, payload.id) are the
// produced object; a relation under an envelope
// (data.author.id) is not.
func TestWave38EnvelopeChains(t *testing.T) {
	chain := map[string]any{"type": "object", "properties": map[string]any{
		"data": map[string]any{"type": "object", "properties": map[string]any{
			"items": map[string]any{"type": "array", "items": hardeningProps("id")},
			"total": map[string]any{"type": "integer"},
		}},
	}}
	payload := map[string]any{"type": "object", "properties": map[string]any{
		"payload": hardeningProps("id"),
	}}
	relation := map[string]any{"type": "object", "properties": map[string]any{
		"data": map[string]any{"type": "object", "properties": map[string]any{
			"author": hardeningProps("id"),
		}},
	}}
	s := hardeningSpec(map[string]any{
		"/api/posts":        map[string]any{"post": hardeningOp("200", chain)},
		"/api/posts/{id}":   map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		"/api/widgets":      map[string]any{"post": hardeningOp("200", payload)},
		"/api/widgets/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		"/api/notes":        map[string]any{"post": hardeningOp("200", relation)},
		"/api/notes/{id}":   map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
	})
	g := BuildDependencyGraph(s)
	if len(g.Edges) != 2 || len(g.Unresolved) != 1 || g.Unresolved[0].Path != "/api/notes/{id}" {
		t.Fatalf("edges=%+v unresolved=%+v, want posts+widgets fed, notes unresolved", g.Edges, g.Unresolved)
	}
}

// Spec spellings a strict lookup drops: a "2XX" response key
// (valid OpenAPI), a vendor +json media type, and a padded
// status key still declare the producer schema. A default-only
// error schema with an id must not manufacture a producer when
// a real 2xx schema without one exists.
func TestWave38SpecSpellingVariants(t *testing.T) {
	op := func(status, media string, schema map[string]any) map[string]any {
		return map[string]any{"responses": map[string]any{
			status: map[string]any{"content": map[string]any{media: map[string]any{"schema": schema}}},
		}}
	}
	s := hardeningSpec(map[string]any{
		"/api/a":      map[string]any{"post": op("2XX", "application/json", hardeningProps("id"))},
		"/api/a/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		"/api/b":      map[string]any{"post": op("201", "application/vnd.api+json", hardeningProps("id"))},
		"/api/b/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		"/api/c":      map[string]any{"post": op(" 201 ", "Application/JSON; charset=utf-8", hardeningProps("id"))},
		"/api/c/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
		"/api/d": map[string]any{"post": map[string]any{"responses": map[string]any{
			"200":     map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": hardeningProps("name")}}},
			"default": map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": hardeningProps("id")}}},
		}}},
		"/api/d/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("t"))},
	})
	g := BuildDependencyGraph(s)
	if len(g.Edges) != 3 {
		t.Fatalf("edges = %+v, want a/b/c fed", g.Edges)
	}
	if len(g.Unresolved) != 1 || g.Unresolved[0].Path != "/api/d/{id}" {
		t.Fatalf("unresolved = %+v, want only d (default error id is not a producer)", g.Unresolved)
	}
	// Method padding/case on a direct call still finds the op.
	fields := ProducerIDFields(s, models.Operation{Method: " post ", Path: "/api/a"})
	if !fields["id"] {
		t.Fatalf("ProducerIDFields(padded method) = %v, want id", fields)
	}
	// Determinism + empty/huge shapes stay quiet and stable.
	paths := map[string]any{}
	for i := 0; i < 200; i++ {
		base := fmt.Sprintf("/api/r%03d", i)
		paths[base] = map[string]any{"post": hardeningOp("201", hardeningProps("id"))}
		paths[base+"/{id}"] = map[string]any{"get": hardeningOp("200", hardeningProps("name"))}
	}
	first := fmt.Sprintf("%+v", BuildDependencyGraph(hardeningSpec(paths)).Edges)
	for i := 0; i < 20; i++ {
		if got := fmt.Sprintf("%+v", BuildDependencyGraph(hardeningSpec(paths)).Edges); got != first {
			t.Fatal("edge order not deterministic")
		}
	}
	if g := BuildDependencyGraph(map[string]any{"paths": map[string]any{strings.Repeat("/x", 5000): "nope"}}); len(g.Edges) != 0 {
		t.Fatalf("malformed huge spec edges = %+v", g.Edges)
	}
}
