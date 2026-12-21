package depgraph

// Wave 20 (extra BC) hardening: an encoded slash inside
// one segment must not collide with a real two-segment
// prefix, chained/percent-encoded response $refs must
// still resolve, nested-list producers count, separator
// spellings of a name normalise together (va lid is
// valid, not an id), control characters never ride into
// returned names, and redaction must not duplicate edges.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave20EncodedSlashPrefixDoesNotCollide(t *testing.T) {
	// /api%2Fposts is ONE segment; /api/posts is two.
	// They are different collections and must not feed
	// each other, while a plain percent-encoded letter
	// (%6Eotes) is the same collection as notes.
	s := hardeningSpec(map[string]any{
		"/api%2Fposts":    map[string]any{"post": hardeningOp("201", hardeningProps("id"))},
		"/api/posts/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
		"/api/posts":      map[string]any{"post": hardeningOp("201", hardeningProps("postId"))},
		"/api/notes":      map[string]any{"post": hardeningOp("201", hardeningProps("noteId"))},
		"/api/%6Eotes/{noteId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("title")),
		},
	})
	g := BuildDependencyGraph(s)
	for _, e := range g.Edges {
		if e.Producer.Path == "/api%2Fposts" {
			t.Fatalf("encoded-slash producer fed a two-segment consumer: %+v", e)
		}
	}
	// The bare-{id} consumer is fed by /api/posts POST
	// (bare param, id-like field) — by design. What must
	// not happen is the %2F producer appearing, or the
	// percent-encoded-letter consumer going unresolved.
	found := false
	for _, e := range g.Edges {
		if e.Consumer.Path == "/api/%6Eotes/{noteId}" && e.Producer.Path == "/api/notes" {
			found = true
		}
	}
	if !found || len(g.Unresolved) != 0 {
		t.Fatalf("percent-encoded-letter consumer not fed by plain producer: edges=%+v unresolved=%+v",
			g.Edges, g.Unresolved)
	}
	if templateSignature("/a%2Fb/{id}") == templateSignature("/a/b/{id}") {
		t.Fatal("templateSignature collides encoded slash with real segments")
	}
	if canonicalPrefix([]string{"api/posts"}) == canonicalPrefix([]string{"api", "posts"}) {
		t.Fatal("canonicalPrefix collides one segment with two")
	}
}

func TestWave20ChainedAndEncodedResponseRefs(t *testing.T) {
	// A response $ref pointing at another response $ref,
	// and a percent-encoded component name in the
	// pointer, are both legal OpenAPI spellings; neither
	// may silently drop the producer. A ref cycle must
	// terminate unresolved, not hang.
	s := hardeningSpec(map[string]any{
		"/api/posts": map[string]any{"post": map[string]any{"responses": map[string]any{
			"201": map[string]any{"$ref": "#/components/responses/Created"},
		}}},
		"/api/posts/{postId}": map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
		"/api/docs": map[string]any{"post": map[string]any{"responses": map[string]any{
			"201": map[string]any{"$ref": "#/components/responses/Doc%20Created"},
		}}},
		"/api/docs/{docId}": map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
		"/api/loops": map[string]any{"post": map[string]any{"responses": map[string]any{
			"201": map[string]any{"$ref": "#/components/responses/LoopA"},
		}}},
		"/api/loops/{loopId}": map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
	})
	s["components"] = map[string]any{"responses": map[string]any{
		"Created": map[string]any{"$ref": "#/components/responses/CreatedReal"},
		"CreatedReal": map[string]any{"content": map[string]any{
			"application/json": map[string]any{"schema": hardeningProps("postId")},
		}},
		"Doc Created": map[string]any{"content": map[string]any{
			"application/json": map[string]any{"schema": hardeningProps("docId")},
		}},
		"LoopA": map[string]any{"$ref": "#/components/responses/LoopB"},
		"LoopB": map[string]any{"$ref": "#/components/responses/LoopA"},
	}}
	g := BuildDependencyGraph(s)
	if len(g.Edges) != 2 {
		t.Fatalf("edges = %+v, want posts+docs via chained/encoded refs", g.Edges)
	}
	if len(g.Unresolved) != 1 || g.Unresolved[0].Path != "/api/loops/{loopId}" {
		t.Fatalf("unresolved = %+v, want only the ref-cycle consumer", g.Unresolved)
	}
}

func TestWave20NestedListProducer(t *testing.T) {
	// [[{id}]] and data: [[{id}]] still declare the
	// produced object's id; a relation inside nested
	// lists (author: [[{id}]]) still does not.
	nested := map[string]any{"type": "array", "items": map[string]any{
		"type": "array", "items": hardeningProps("id"),
	}}
	enveloped := map[string]any{"type": "object", "properties": map[string]any{
		"data": nested,
	}}
	relation := map[string]any{"type": "object", "properties": map[string]any{
		"author": nested,
	}}
	s := hardeningSpec(map[string]any{
		"/api/posts":      map[string]any{"get": hardeningOp("200", nested)},
		"/api/posts/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
		"/api/docs":       map[string]any{"get": hardeningOp("200", enveloped)},
		"/api/docs/{id}":  map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
		"/api/teams":      map[string]any{"get": hardeningOp("200", relation)},
		"/api/teams/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
	})
	g := BuildDependencyGraph(s)
	if len(g.Edges) != 2 || len(g.Unresolved) != 1 ||
		g.Unresolved[0].Path != "/api/teams/{id}" {
		t.Fatalf("edges=%+v unresolved=%+v, want posts+docs fed, teams unresolved",
			g.Edges, g.Unresolved)
	}
}

func TestWave20SeparatorSpellingsNormaliseTogether(t *testing.T) {
	// "post id" / "post.id" are the same name as postId;
	// "va lid" is valid (no identifier), not an id field
	// manufactured by a stray separator.
	if !paramMatches("postId", "post id") || !paramMatches("post.id", "POST ID") {
		t.Fatal("separator spellings of postId must match")
	}
	if isIDLike("va lid") || isIDLike("v.a.l.i.d") || isIDLike("pa id") {
		t.Fatal("separator-split non-id words must not be id-like")
	}
	s := hardeningSpec(map[string]any{
		"/api/stats":      map[string]any{"post": hardeningOp("200", hardeningProps("va lid", "pa id"))},
		"/api/stats/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
		"/api/posts":      map[string]any{"post": hardeningOp("201", hardeningProps("post id"))},
		"/api/posts/{postId}": map[string]any{
			"get": hardeningOp("200", hardeningProps("title")),
		},
	})
	g := BuildDependencyGraph(s)
	if len(g.Edges) != 1 || g.Edges[0].Consumer.Path != "/api/posts/{postId}" ||
		len(g.Unresolved) != 1 || g.Unresolved[0].Path != "/api/stats/{id}" {
		t.Fatalf("edges=%+v unresolved=%+v, want only posts fed", g.Edges, g.Unresolved)
	}
}

func TestWave20ControlCharsNeverInReturnedNames(t *testing.T) {
	// A field name carrying a newline + forged log line
	// is still id-like by suffix; the returned field set
	// (printed verbatim by the CLI) must not carry the
	// control characters.
	s := hardeningSpec(map[string]any{
		"/api/posts": map[string]any{"post": hardeningOp("201",
			hardeningProps("evil\nFAKE LOG postId", "tab\tpostUuid"))},
	})
	fields := ProducerIDFields(s, models.Operation{Method: "POST", Path: "/api/posts"})
	if len(fields) == 0 {
		t.Fatal("ProducerIDFields empty, want the id-like fields (sanitised)")
	}
	for field := range fields {
		if strings.ContainsAny(field, "\n\r\t") {
			t.Fatalf("returned field name carries controls: %q", field)
		}
	}
}

func TestWave20RedactionDoesNotDuplicateEdges(t *testing.T) {
	// Two producers differing only in a secret-shaped
	// trailing segment display identically after
	// redaction; the graph must not list the same edge
	// (or unresolved consumer) twice.
	s := hardeningSpec(map[string]any{
		"/api/posts/sk-live-aaaa1111bbbb2222": map[string]any{
			"post": hardeningOp("201", hardeningProps("id"))},
		"/api/posts/sk-live-cccc3333dddd4444": map[string]any{
			"post": hardeningOp("201", hardeningProps("id"))},
		"/api/posts/{id}": map[string]any{"get": hardeningOp("200", hardeningProps("title"))},
		"/api/notes/{id}/sk-live-aaaa1111bbbb2222": map[string]any{
			"get": hardeningOp("200", hardeningProps("title"))},
		"/api/notes/{id}/sk-live-cccc3333dddd4444": map[string]any{
			"get": hardeningOp("200", hardeningProps("title"))},
	})
	g := BuildDependencyGraph(s)
	if len(g.Edges) != 1 {
		t.Fatalf("edges = %+v, want 1 deduplicated edge", g.Edges)
	}
	if strings.Contains(g.Edges[0].Producer.Path, "sk-live") {
		t.Fatalf("edge producer leaks secret segment: %+v", g.Edges[0])
	}
	if len(g.Unresolved) != 1 {
		t.Fatalf("unresolved = %+v, want 1 deduplicated consumer", g.Unresolved)
	}
}
