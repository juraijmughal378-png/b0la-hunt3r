package searchfilter

// Hardening extra wave 5 (2026-12-20): dot-notation and
// JSON-value filter nesting, regex match-all terms,
// search_term/fulltext/autocomplete spellings, zero-width
// method/param spellings, backslash and dot-segment
// template normalisation.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave5DeepFilterSpellings(t *testing.T) {
	deep := []string{
		"https://api.example.test/products?filter.a.b.c=1",
		"https://api.example.test/products?where.a.b.c=1",
		`https://api.example.test/products?filter={"a":{"b":{"c":1}}}`,
		`https://api.example.test/products?filter=[[{"a":1}]]`,
	}
	for _, u := range deep {
		out := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if !verdicts(out)[VerdictDeepFilter] {
			t.Fatalf("%s: deep filter missing: %+v", u, out)
		}
		for _, e := range out {
			if e.Verdict == VerdictDeepFilter && e.MaxDepth != 3 {
				t.Fatalf("%s: depth=%d, want 3", u, e.MaxDepth)
			}
			if strings.Contains(e.Param+e.Detail(), `"a"`) {
				t.Fatalf("%s: filter value recorded: %+v", u, e)
			}
		}
	}
	quiet := []string{
		"https://api.example.test/products?filter.name=x",
		"https://api.example.test/products?filter.a.b=1",
		`https://api.example.test/products?filter={"status":"open"}`,
		"https://api.example.test/products?filter=notjson{{{",
	}
	for _, u := range quiet {
		out := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if verdicts(out)[VerdictDeepFilter] {
			t.Fatalf("%s: deep filter invented: %+v", u, out)
		}
	}
}

func TestWave5WildcardAndShapeSpellings(t *testing.T) {
	for _, u := range []string{
		"https://api.example.test/search?q=.*",
		"https://api.example.test/search?q=.%2B",
		"https://api.example.test/products?search_term=*",
		"https://api.example.test/products?searchTerm=%25",
	} {
		out := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if !verdicts(out)[VerdictWildcard] {
			t.Fatalf("%s: wildcard missing: %+v", u, out)
		}
	}
	// Path-only shapes, no search parameter to carry them.
	for _, u := range []string{
		"https://api.example.test/fulltext?x=1",
		"https://api.example.test/autocomplete?x=1",
		"https://api.example.test/products?keywords=widget",
	} {
		if out := Analyze([]models.Exchange{ex("alice", "GET", u, 200)}); len(out) == 0 {
			t.Fatalf("%s must be search-shaped", u)
		}
	}
	if out := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/research?x=1", 200),
	}); len(out) != 0 {
		t.Fatalf("research must stay quiet: %+v", out)
	}
}

func TestWave5ZeroWidthAndTemplateNormalisation(t *testing.T) {
	out := Analyze([]models.Exchange{
		ex("alice", "G\u200bET", "https://api.example.test/search?q\u200b=*", 200),
	})
	if !verdicts(out)[VerdictWildcard] {
		t.Fatalf("zero-width method/param dropped: %+v", out)
	}
	out = Analyze([]models.Exchange{
		ex("alice", "GET", `https://api.example.test/api\search?q=x`, 200),
		ex("alice", "GET", "https://api.example.test/api/../search?q=y", 200),
		ex("alice", "GET", "https://api.example.test/search/./x?q=z", 200),
	})
	templates := map[string]int{}
	for _, e := range out {
		templates[e.Template] = e.Hits
		if strings.ContainsAny(e.Template, "\\") ||
			strings.Contains(e.Template, "..") ||
			strings.Contains(e.Template, "/./") {
			t.Fatalf("unnormalised template %q", e.Template)
		}
	}
	if templates["/api/search"] != 1 || templates["/search"] != 1 ||
		templates["/search/x"] != 1 {
		t.Fatalf("templates = %v, want normalised grouping", templates)
	}
}
