package searchfilter

// Hardening extra wave32 CB (2026-12-20): reviewer
// second pass over the wave5 hardening.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave32ReviewerSecondPass(t *testing.T) {
	// dot-param token leak
	tok := "sk_" + "live_51H7exampleTOKENvalue1234567890abcd"
	out := Analyze([]models.Exchange{ex("alice", "GET", "https://x.test/products?filter."+tok+".b.c=1", 200)})
	for _, e := range out {
		if strings.Contains(e.Param+e.Detail()+e.Template, tok) {
			t.Errorf("LEAK dot param: %+v", e)
		}
	}
	out = Analyze([]models.Exchange{ex("alice", "GET", "https://x.test/products?sort."+tok+"=1", 200)})
	for _, e := range out {
		if strings.Contains(e.Param+e.Detail(), tok) {
			t.Errorf("LEAK sort dot param: %+v", e)
		}
	}
	// mixed nesting
	for _, u := range []string{
		"https://x.test/products?filter[a].b.c=1",
		"https://x.test/products?filter.a[b][c]=1",
		`https://x.test/products?filter[a]={"b":{"c":1}}`,
		`https://x.test/products?filter={"a":1,"b":2,"c":3,"d":4,"e":5}`,
	} {
		out = Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if !verdicts(out)[VerdictDeepFilter] {
			t.Errorf("MISS deep %s -> %+v", u, out)
		}
	}
	// wildcard spellings
	for _, u := range []string{
		"https://x.test/search?q=*%E2%80%8B",
		"https://x.test/search?q=%5E.*%24",
		"https://x.test/search?q=%5E.%2B%24",
	} {
		out = Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if !verdicts(out)[VerdictWildcard] {
			t.Errorf("MISS wildcard %s -> %+v", u, out)
		}
	}
	// zero-width path token, sort/search param spellings
	for _, u := range []string{
		"https://x.test/sea%E2%80%8Brch?x=1",
		"https://x.test/products?ordering=-created",
		"https://x.test/products?sort_field=created",
		"https://x.test/products?search_query=widget",
	} {
		out = Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if len(out) == 0 {
			t.Errorf("MISS shape %s", u)
		}
	}
	// double-encoded filter brackets
	out = Analyze([]models.Exchange{ex("alice", "GET", "https://x.test/products?filter%255Ba%255D%255Bb%255D%255Bc%255D=1", 200)})
	if !verdicts(out)[VerdictDeepFilter] {
		t.Errorf("MISS double-encoded deep -> %+v", out)
	}
}

// Negative controls: the second pass must not invent
// depth, wildcards or redactions for plain spellings.
func TestWave32NegativeControls(t *testing.T) {
	for _, u := range []string{
		"https://x.test/products?filter[a.b.c]=1",
		`https://x.test/products?filter[a]={"b":1}`,
		`https://x.test/products?filter={"a":1,"b":2,"c":3,"d":4}`,
		"https://x.test/search?q=%252A",
		"https://x.test/search?q=**",
	} {
		out := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if verdicts(out)[VerdictDeepFilter] || verdicts(out)[VerdictWildcard] {
			t.Fatalf("%s invented a loud verdict: %+v", u, out)
		}
	}
	// Plain dot keys stay readable schema.
	out := Analyze([]models.Exchange{ex("alice", "GET", "https://x.test/products?sort.created_at=1", 200)})
	found := false
	for _, e := range out {
		if e.Verdict == VerdictSort && e.Param == "sort.created_at" {
			found = true
		}
	}
	if !found {
		t.Fatalf("sort.created_at param mangled: %+v", out)
	}
}
