package models

import (
	"strings"
	"testing"
)

// Wave 7B (template injection): an endpoint template is
// printed into reports other tools render, so a path
// segment carrying template-engine delimiters, markup or
// control characters is not route structure and must fold
// instead of printing verbatim. Encoded spellings
// (percent, double-percent, HTML entity, fullwidth,
// zero-width-spliced) decode/render to the same payload.
func TestWave7BTemplateInjectionSegmentsFold(t *testing.T) {
	segments := []string{
		"{{7*7}}",
		"{{config.items()}}",
		"{% if x %}y{% endif %}",
		"${7*7}",
		"#{7*7}",
		"<%=7*7%>",
		"<% x %>",
		"*{7*7}",
		"[[${7*7}]]",
		"x-{{7*7}}",
		"{{7*7}}-suffix",
		"%7B%7B7*7%7D%7D",
		"%257B%257B7*7%257D%257D",
		"&#123;&#123;7*7&#125;&#125;",
		"｛｛7*7｝｝",
		"{\u200b{7*7}}",
		"<script>alert(1)</script>",
		"<img src=x onerror=alert(1)>",
		"[click](https://evil.example.test)",
		"`code`",
		"a\nb",
		"a\rb",
		"a\tb",
		"\x1b[31mred",
	}
	for _, segment := range segments {
		if got := FoldPathSegment(segment); got != "{redacted}" {
			t.Errorf("FoldPathSegment(%q) = %q, want {redacted}", segment, got)
		}
	}
	if got := RedactPath("/api/search/{{7*7}}/results"); got != "/api/search/{redacted}/results" {
		t.Errorf("RedactPath template segment = %q", got)
	}
	if got := RedactURL("https://api.example.test/search/%7B%7B7*7%7D%7D"); strings.Contains(got, "{{") {
		t.Errorf("RedactURL leaked template segment: %q", got)
	}
}

// Wave 7B (placeholders and route words stay): the
// single-brace parameter spellings templates exist to
// print, Flask-style <id>, and ordinary slugs/filenames
// are structure, not injection.
func TestWave7BTemplateLookalikesKept(t *testing.T) {
	for _, segment := range []string{
		"{id}",
		"{userId}",
		"{redacted}",
		"{draft}",
		"<id>",
		"<int:id>",
		"documents",
		"password-reset-confirmation",
		"appsettings.Production.json",
		"[draft]",
		"price$5",
		"hash#tag",
		"a+b",
	} {
		if got := FoldPathSegment(segment); got != segment {
			t.Errorf("FoldPathSegment(%q) = %q, want unchanged", segment, got)
		}
	}
}
