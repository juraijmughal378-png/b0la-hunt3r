package searchfilter

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 45: identity/method padding, param-name folding,
// search-shape spellings, semicolon separators, template.

func TestWave45IdentityMethodPadding(t *testing.T) {
	out := Analyze([]models.Exchange{
		ex(" alice ", " get ", "https://api.example.test/search?q=x", 200),
		ex("alice\nFAKE", "G ET", "https://api.example.test/search?q=y", 200),
		ex("alice\u200b", "GET", "https://api.example.test/search?q=z", 200),
	})
	if len(out) != 1 || out[0].Method != "GET" || out[0].Hits != 3 {
		t.Fatalf("padded method/identity must group: %+v", out)
	}
	if !reflect.DeepEqual(out[0].Identities, []string{"alice"}) {
		t.Fatalf("identities=%q", out[0].Identities)
	}
	if strings.Contains(out[0].Detail(), "\n") || strings.Contains(out[0].Detail(), "FAKE") {
		t.Fatalf("detail injection: %q", out[0].Detail())
	}
	// Non-GET still ignored.
	if out := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/search?q=x", 200),
	}); len(out) != 0 {
		t.Fatalf("POST search flagged: %+v", out)
	}
}

func TestWave45ParamNameFolding(t *testing.T) {
	secret := "filter[Ab3dEf6hIjKlMnOpQrStUvWx][x][y]"
	out := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/products?"+secret+"=1", 200),
	})
	found := false
	for _, e := range out {
		if strings.Contains(e.Param, "Ab3dEf6h") || strings.Contains(e.Detail(), "Ab3dEf6h") {
			t.Fatalf("param name leaks token-shaped bracket content: %+v", e)
		}
		if e.Verdict == VerdictDeepFilter {
			found = true
			if e.MaxDepth != 3 {
				t.Fatalf("depth=%d", e.MaxDepth)
			}
		}
	}
	if !found {
		t.Fatalf("deep filter missing: %+v", out)
	}
	// Plain field names remain readable schema.
	out = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/products?filter[spec][weight][gt]=10", 200),
	})
	for _, e := range out {
		if e.Verdict == VerdictDeepFilter && e.Param != "filter[spec][weight][gt]" {
			t.Fatalf("plain param folded away: %q", e.Param)
		}
	}
}

func TestWave45SearchShapeSpellings(t *testing.T) {
	shaped := []string{
		"https://api.example.test/searchUsers",
		"https://api.example.test/api/search.json",
		"https://api.example.test/products?sort[]=price",
		"https://api.example.test/products?q[]=x",
		"https://api.example.test/products?filter.name=x&sort=price",
	}
	for _, u := range shaped {
		if out := Analyze([]models.Exchange{ex("alice", "GET", u, 200)}); len(out) == 0 {
			t.Fatalf("%s must be search-shaped", u)
		}
	}
	quiet := []string{
		"https://api.example.test/research/papers",
		"https://api.example.test/finder",
		"https://api.example.test/products?sorted=price",
		"https://api.example.test/products?queryx=1",
	}
	for _, u := range quiet {
		if out := Analyze([]models.Exchange{ex("alice", "GET", u, 200)}); len(out) != 0 {
			t.Fatalf("%s must stay quiet: %+v", u, out)
		}
	}
	// sort[] earns the sort verdict, param recorded folded.
	out := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/products?sort[]=price", 200),
	})
	if !verdicts(out)[VerdictSort] {
		t.Fatalf("sort[] verdict missing: %+v", out)
	}
}

func TestWave45SemicolonSeparator(t *testing.T) {
	out := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/products?a=1;filter[x][y][z]=1", 200),
		ex("alice", "GET", "https://api.example.test/products?a=1;q=*", 200),
	})
	seen := verdicts(out)
	if !seen[VerdictDeepFilter] || !seen[VerdictWildcard] {
		t.Fatalf("semicolon-separated params dropped: %+v", out)
	}
}

func TestWave45TemplateAndDeterminism(t *testing.T) {
	out := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/search/foo%0aFAKE?q=x", 200),
		ex("alice", "GET", "https://api.example.test/search;jsessionid=SHORTSECRET?q=x", 200),
	})
	for _, e := range out {
		if strings.ContainsAny(e.Template, "\n\r") ||
			strings.Contains(e.Template, "SHORTSECRET") ||
			strings.Contains(e.Detail(), "SHORTSECRET") {
			t.Fatalf("template=%q detail=%q", e.Template, e.Detail())
		}
	}
	in := []models.Exchange{
		ex("bob", "GET", "https://api.example.test/search?q=*&sort=price", 200),
		ex("alice", "GET", "https://api.example.test/products?filter[a][b][c]=1", 200),
		ex("alice", "GET", "https://api.example.test/search?q=widget", 404),
	}
	rev := []models.Exchange{in[2], in[1], in[0]}
	if a, b := Analyze(in), Analyze(rev); !reflect.DeepEqual(a, b) {
		t.Fatalf("order changed output:\n%+v\n%+v", a, b)
	}
	if Analyze(nil) == nil || len(Analyze(nil)) != 0 {
		t.Fatal("nil input must give empty non-nil")
	}
	// Huge query: many keys bounded work, exact verdict.
	var sb strings.Builder
	sb.WriteString("https://api.example.test/search?q=x")
	for i := 0; i < 5000; i++ {
		sb.WriteString("&k=v")
	}
	if out := Analyze([]models.Exchange{ex("alice", "GET", sb.String(), 200)}); len(out) != 1 {
		t.Fatalf("huge query: %+v", out)
	}
}
