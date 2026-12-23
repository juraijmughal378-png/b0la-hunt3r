package gqllab

import (
	"fmt"
	"strings"
	"testing"
)

// Wave5D (2026-12-22 evening): direct tests for the
// introspection type-name mapping, literal stripper,
// directive skipping and nodes(ids:) argument coercion.
// These guard the lab executor against judging a
// discovery-shaped document differently from a real
// GraphQL server.

func TestWave5DCanonicalTypeName(t *testing.T) {
	cases := map[string]string{
		"__Schema":     "Schema",
		"__Type":       "Type",
		"__Field":      "Field",
		"__Directive":  "Directive",
		"__InputValue": "InputValue",
		"Document":     "Document", // ordinary types pass through
		"__EnumValue":  "__EnumValue",
		"":             "",
	}
	for in, want := range cases {
		if got := canonicalTypeName(in); got != want {
			t.Errorf("canonicalTypeName(%q) = %q, want %q", in, got, want)
		}
	}
	if !isDocumentNodePair("Document", "Node") || !isDocumentNodePair("Node", "Document") {
		t.Error("Document/Node must pair both ways")
	}
	if isDocumentNodePair("Document", "Document") || isDocumentNodePair("User", "Node") {
		t.Error("non Document/Node pair must not pair")
	}
}

func TestWave5DStripLiterals(t *testing.T) {
	// Length and newlines are preserved; comment and string
	// contents are blanked so keyword scans cannot see them.
	in := "{ paste(id: \"mutation\") } # deletePaste\n{ ok }"
	out := stripLiterals(in)
	if len(out) != len(in) {
		t.Fatalf("stripLiterals changed length %d -> %d", len(in), len(out))
	}
	if strings.Contains(out, "mutation") || strings.Contains(out, "deletePaste") {
		t.Errorf("literal/comment survived stripping: %q", out)
	}
	if !strings.Contains(out, "paste") || !strings.Contains(out, "\n{ ok }") {
		t.Errorf("code/newline damaged by stripping: %q", out)
	}
	// CR-terminated comment ends at the CR.
	out = stripLiterals("# mutation\r{ ok }")
	if strings.Contains(out, "mutation") || !strings.Contains(out, "{ ok }") {
		t.Errorf("CR comment stripping wrong: %q", out)
	}
	// Escaped quote inside a string does not end it early:
	// the mutation after \" is still inside the literal.
	out = stripLiterals(`{ f(arg: "a\" mutation") }`)
	if strings.Contains(out, "mutation") {
		t.Errorf("escaped-quote string leaked: %q", out)
	}
	// Unterminated string blanks to end without panic.
	out = stripLiterals(`{ f(arg: "mutation`)
	if strings.Contains(out, "mutation") {
		t.Errorf("unterminated string leaked: %q", out)
	}
	// Unterminated comment at EOF.
	out = stripLiterals("{ ok } # mutation")
	if strings.Contains(out, "mutation") || !strings.Contains(out, "{ ok }") {
		t.Errorf("EOF comment stripping wrong: %q", out)
	}
	if stripLiterals("") != "" {
		t.Error("empty input must stay empty")
	}
}

func TestWave5DSkipDirectives(t *testing.T) {
	mk := func(doc string) *gqlParser {
		toks, err := tokeniseGraphQL(doc)
		if err != nil {
			t.Fatalf("tokenise %q: %v", doc, err)
		}
		return &gqlParser{toks: toks}
	}
	// No directive: no-op, position unchanged.
	p := mk("{ ok }")
	if err := p.skipDirectives(); err != nil || p.pos != 0 {
		t.Errorf("no-directive skip: err=%v pos=%d", err, p.pos)
	}
	// Stacked directives with and without args are consumed,
	// leaving the next token for the caller.
	p = mk("@include(if: true) @deprecated { ok }")
	if err := p.skipDirectives(); err != nil {
		t.Fatalf("skip stacked directives: %v", err)
	}
	if tok, ok := p.peek(); !ok || tok.text != "{" {
		t.Errorf("after skip peek = %+v ok=%v, want {", tok, ok)
	}
	// @skip with a renamed argument is a validation error,
	// not silently dropped.
	p = mk("@skip(unless: true) { ok }")
	if err := p.skipDirectives(); err == nil {
		t.Error("@skip(unless:) must error")
	}
	// Directive without a name errors.
	p = mk("@ { ok }")
	if err := p.skipDirectives(); err == nil {
		t.Error("nameless directive must error")
	}
}

func TestWave5DArgStringsCoercion(t *testing.T) {
	vars := map[string]any{
		"one":  "doc-1",
		"many": []any{"doc-1", "doc-2"},
		"nums": []any{float64(3)},
	}
	cases := []struct {
		name string
		args map[string]any
		want []string
	}{
		{"absent", map[string]any{}, nil},
		{"single string", map[string]any{"ids": "doc-9"}, []string{"doc-9"}},
		{"int literal", map[string]any{"ids": numberValue("42")}, []string{"42"}},
		{"float literal refused", map[string]any{"ids": numberValue("4.2")}, nil},
		{"string slice copied", map[string]any{"ids": []string{"a", "b"}}, []string{"a", "b"}},
		{"var single", map[string]any{"ids": varRef{"one"}}, []string{"doc-1"}},
		{"var list", map[string]any{"ids": varRef{"many"}}, []string{"doc-1", "doc-2"}},
		{"list with var element", map[string]any{"ids": []any{varRef{"one"}, "doc-2"}}, []string{"doc-1", "doc-2"}},
		{"list with int element", map[string]any{"ids": []any{numberValue("7"), "doc-2"}}, []string{"7", "doc-2"}},
		{"list drops non-id element", map[string]any{"ids": []any{true, "doc-2"}}, []string{"doc-2"}},
		{"wrong type", map[string]any{"ids": true}, nil},
	}
	for _, tc := range cases {
		f := rootField{Args: tc.args}
		got := f.argStrings("ids", vars)
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: argStrings = %v, want %v", tc.name, got, tc.want)
		}
	}
	// The []string result is a copy: mutating it must not
	// reach back into the parsed arguments.
	src := []string{"a"}
	got := rootField{Args: map[string]any{"ids": src}}.argStrings("ids", nil)
	got[0] = "mutated"
	if src[0] != "a" {
		t.Error("argStrings aliased the source slice")
	}
}

func TestWave5DArgStringsStrict(t *testing.T) {
	vars := map[string]any{"ids": []any{"a", float64(2)}}
	ok := []struct {
		name string
		args map[string]any
		want []string
	}{
		{"strings", map[string]any{"ids": []any{"a", "b"}}, []string{"a", "b"}},
		{"string slice", map[string]any{"ids": []string{"a"}}, []string{"a"}},
		{"single string", map[string]any{"ids": "a"}, []string{"a"}},
		{"int literal", map[string]any{"ids": numberValue("-3")}, []string{"-3"}},
		{"var list with float id", map[string]any{"ids": varRef{"ids"}}, []string{"a", "2"}},
	}
	for _, tc := range ok {
		got, msg := rootField{Args: tc.args}.argStringsStrict("ids", vars)
		if msg != "" || fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: = %v, %q; want %v", tc.name, got, msg, tc.want)
		}
	}
	got, msg := rootField{Args: map[string]any{"ids": []any{varRef{"one"}}}}.
		argStringsStrict("ids", map[string]any{"one": "doc-1"})
	if msg != "" || fmt.Sprint(got) != "[doc-1]" {
		t.Errorf("var element: = %v, %q", got, msg)
	}
	bad := []struct {
		name string
		args map[string]any
	}{
		{"absent", map[string]any{}},
		{"not a list", map[string]any{"ids": true}},
		{"bool element", map[string]any{"ids": []any{true}}},
		{"fractional float element", map[string]any{"ids": []any{1.5}}},
		{"float literal element", map[string]any{"ids": []any{numberValue("1.5")}}},
		{"leading-zero literal", map[string]any{"ids": []any{numberValue("007")}}},
	}
	for _, tc := range bad {
		if _, msg := (rootField{Args: tc.args}).argStringsStrict("ids", vars); msg == "" {
			t.Errorf("%s: strict must error, got success", tc.name)
		}
	}
	// Oversized list is refused whole, never truncated
	// (truncation would shift error-path indices).
	big := make([]any, MaxNodesIDs+1)
	for i := range big {
		big[i] = "x"
	}
	if _, msg := (rootField{Args: map[string]any{"ids": big}}).argStringsStrict("ids", nil); msg == "" {
		t.Error("oversized ids list must error")
	}
	// Exactly at the cap is accepted.
	got, msg = rootField{Args: map[string]any{"ids": big[:MaxNodesIDs]}}.argStringsStrict("ids", nil)
	if msg != "" || len(got) != MaxNodesIDs {
		t.Errorf("at-cap list: len=%d msg=%q", len(got), msg)
	}
}

func TestWave5DTokeniseEscapes(t *testing.T) {
	toks, err := tokeniseGraphQL("\ufeff{ f(arg: \"a\\nb\\u002dc\", other: \"\"\"block\"\"\") } # comment\n")
	if err != nil {
		t.Fatalf("tokenise: %v", err)
	}
	var strs []string
	for _, tok := range toks {
		if tok.kind == "string" {
			strs = append(strs, tok.text)
		}
	}
	if fmt.Sprint(strs) != fmt.Sprint([]string{"a\nb-c", "block"}) {
		t.Errorf("string tokens = %q", strs)
	}
	// Surrogate pair escape decodes to one rune.
	toks, err = tokeniseGraphQL(`{ f(arg: "\ud83d\ude00") }`)
	if err != nil || len(toks) == 0 {
		t.Fatalf("surrogate tokenise: %v", err)
	}
	found := false
	for _, tok := range toks {
		if tok.kind == "string" && tok.text == "\U0001F600" {
			found = true
		}
	}
	if !found {
		t.Errorf("surrogate pair not decoded: %+v", toks)
	}
	for _, bad := range []string{
		`{ f(arg: """unterminated) }`,
		`{ f(arg: "\u12") }`,
		`{ f(arg: "\uZZZZ") }`,
	} {
		if _, err := tokeniseGraphQL(bad); err == nil {
			t.Errorf("tokenise %q must error", bad)
		}
	}
}
