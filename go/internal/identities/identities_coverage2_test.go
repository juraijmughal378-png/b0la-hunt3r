package identities

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"gopkg.in/yaml.v3"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were LoadIdentities' read error
// and nodeToAny's edge cases: empty document, aliases,
// hand-built error paths, and the unsupported-kind
// fallback.
func TestLoadIdentitiesMissingFile(t *testing.T) {
	if _, err := LoadIdentities("/definitely/not/here/identities.yaml"); err == nil {
		t.Fatalf("missing file must be rejected")
	}
}

func TestNodeToAnyEmptyDocument(t *testing.T) {
	v, err := nodeToAny(&yaml.Node{Kind: yaml.DocumentNode})
	if err != nil || v != nil {
		t.Fatalf("empty document = %v, %v", v, err)
	}
	v, err = nodeToAny(&yaml.Node{})
	if err != nil || v != nil {
		t.Fatalf("zero node = %v, %v", v, err)
	}
}

func TestNodeToAnyAlias(t *testing.T) {
	// YAML anchors/aliases resolve through the alias.
	// (The alias rides a preference cookie: sharing the
	// session cookie itself is refused as one principal
	// since Lane AI, 2026-12-23, however the rest of
	// the material differs.)
	// ParseIdentities takes parsed data, not bytes, so
	// the document goes through nodeToAny first — the
	// same path LoadIdentities uses.
	var node yaml.Node
	doc := "identities:\n  - label: alice\n    auth_headers:\n      Authorization: \"Bearer <redacted>\"\n    cookies:\n      session: sess-a\n      theme: &pref dark\n  - label: bob\n    cookies:\n      session: sess-b\n      theme: *pref\n"
	if err := yaml.Unmarshal([]byte(doc), &node); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	data, err := nodeToAny(&node)
	if err != nil {
		t.Fatalf("nodeToAny: %v", err)
	}
	v, err := ParseIdentities(data)
	if err != nil {
		t.Fatalf("alias document: %v", err)
	}
	if len(v) != 2 {
		t.Fatalf("identities = %d", len(v))
	}
	if v[1].Cookies["theme"] != "dark" {
		t.Fatalf("alias did not resolve: %+v", v[1].Cookies)
	}
}

func TestNodeToAnyHandBuiltErrors(t *testing.T) {
	// A mapping whose value node errors: hand-build a
	// mapping with an unsupported-kind child.
	bad := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "k"},
		{Kind: 99},
	}}
	if _, err := nodeToAny(bad); err == nil {
		t.Fatalf("unsupported child kind must fail")
	}
	// A sequence with the same bad child.
	badSeq := &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{{Kind: 99}}}
	if _, err := nodeToAny(badSeq); err == nil {
		t.Fatalf("unsupported sequence child must fail")
	}
	// An unsupported kind at the top level.
	if _, err := nodeToAny(&yaml.Node{Kind: 99}); err == nil {
		t.Fatalf("unsupported kind must fail")
	}
	// A scalar whose tag disagrees with its value.
	badScalar := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "not-a-number"}
	if _, err := nodeToAny(badScalar); err == nil {
		t.Fatalf("bad int scalar must fail")
	}
	// A mapping whose KEY node errors.
	badKey := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{
		{Kind: 99},
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "v"},
	}}
	if _, err := nodeToAny(badKey); err == nil {
		t.Fatalf("unsupported key kind must fail")
	}
}

func TestNodeToAnyScalarShapes(t *testing.T) {
	// Every scalar tag the converter handles, via a
	// real document parsed to a node tree.
	var node yaml.Node
	doc := "count: 42\nflag: true\nratio: 1.5\nnothing: null\nname: alice\n"
	if err := yaml.Unmarshal([]byte(doc), &node); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	v, err := nodeToAny(&node)
	if err != nil {
		t.Fatalf("nodeToAny: %v", err)
	}
	m, ok := v.(map[any]any)
	if !ok {
		t.Fatalf("top level = %T", v)
	}
	if m["count"] != 42 || m["flag"] != true || m["ratio"] != 1.5 || m["nothing"] != nil || m["name"] != "alice" {
		t.Fatalf("scalars = %+v", m)
	}
	// The alias form still parses end to end through
	// the identities loader (anchors are the alias
	// path through nodeToAny).
	ids, err := func() ([]models.Identity, error) {
		var n2 yaml.Node
		doc2 := "identities:\n  - label: alice\n    auth_headers:\n      Authorization: \"Bearer <redacted>\"\n    cookies:\n      session: \"cookie-a\"\n  - label: bob\n    auth_headers:\n      X-Extra: \"42\"\n    cookies:\n      session: \"cookie-b\"\n"
		if err := yaml.Unmarshal([]byte(doc2), &n2); err != nil {
			return nil, err
		}
		data2, err := nodeToAny(&n2)
		if err != nil {
			return nil, err
		}
		return ParseIdentities(data2)
	}()
	if err != nil {
		t.Fatalf("scalar shapes: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("identities = %d", len(ids))
	}
}
