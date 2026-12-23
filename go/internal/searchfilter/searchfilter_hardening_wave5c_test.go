package searchfilter

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 5C hardening: control characters in a recorded URL
// must not make a served search invisible (browsers strip
// tab/newline from URLs; a DEL or zero-width joiner is the
// same evasion spelling), a fullwidth path spelling groups
// with its ASCII route, a token-shaped identity label is
// never printed, JSON and bracket spellings of one filter
// key count once, only closed bracket groups count toward
// nesting depth, and the common regex match-all spellings
// are wildcards.
func TestWave5CControlAndFullwidthSpellings(t *testing.T) {
	for _, raw := range []string{
		"https://x.test/search?q=*\x7f",
		"https://x.test/sea\nrch?q=*",
		"https://x.test/sea\trch?q=*",
		"https://x.test/sea\u200brch?q=*",
		"https://x.test/ｓｅａｒｃｈ?q=*",
		"https://x.test/search／users?q=*",
	} {
		out := Analyze([]models.Exchange{ex("alice", "GET", raw, 200)})
		if !verdicts(out)[VerdictWildcard] {
			t.Errorf("%q: wildcard missed: %+v", raw, out)
		}
		for _, e := range out {
			if strings.ContainsAny(e.Template, "ｓｅａｒｃｈ／") {
				t.Errorf("%q: template not folded to ASCII route: %q", raw, e.Template)
			}
		}
	}
	// Fullwidth and ASCII spellings of one route aggregate.
	out := Analyze([]models.Exchange{
		ex("alice", "GET", "https://x.test/search?q=widget", 200),
		ex("bob", "GET", "https://x.test/ｓｅａｒｃｈ?q=gadget", 200),
	})
	if len(out) != 1 || out[0].Template != "/search" || out[0].Hits != 2 {
		t.Fatalf("fullwidth route did not group with ASCII: %+v", out)
	}
}

func TestWave5CTokenIdentityNeverPrinted(t *testing.T) {
	token := strings.Repeat("aB3", 12)
	out := Analyze([]models.Exchange{ex(token, "GET", "https://x.test/search?q=*", 200)})
	if len(out) == 0 {
		t.Fatal("no entries")
	}
	for _, e := range out {
		if strings.Contains(e.Detail(), token) || strings.Contains(strings.Join(e.Identities, ","), token) {
			t.Fatalf("token identity leaked: %+v detail=%q", e, e.Detail())
		}
	}
	// Detail is a boundary too: a hand-built entry must not
	// print a token identity or parameter segment either.
	e := Entry{Template: "/search", Method: "GET", Verdict: VerdictSort,
		Param: "sort[" + token + "]", Hits: 1, Identities: []string{token}, Statuses: []int{200}}
	if strings.Contains(e.Detail(), token) {
		t.Fatalf("hand-built entry leaked token: %q", e.Detail())
	}
}

func TestWave5CFilterKeyCountingAndDepth(t *testing.T) {
	// filter={"a":...,"d":...} plus filter[a] is four
	// distinct keys, not five: one key spelled two ways.
	out := Analyze([]models.Exchange{ex("alice", "GET",
		`https://x.test/search?filter={"a":1,"b":2,"c":3,"d":4}&filter[a]=1`, 200)})
	if verdicts(out)[VerdictDeepFilter] {
		t.Fatalf("same filter key double-counted: %+v", out)
	}
	// Dot and bracket spellings of one key count once too;
	// a fifth genuinely distinct key still flags.
	out = Analyze([]models.Exchange{ex("alice", "GET",
		"https://x.test/search?filter[a]=1&filter.b=2&filter[c]=3&filter[d]=4&filter.a=5", 200)})
	if verdicts(out)[VerdictDeepFilter] {
		t.Fatalf("dot/bracket same key double-counted: %+v", out)
	}
	out = Analyze([]models.Exchange{ex("alice", "GET",
		"https://x.test/search?filter[a]=1&filter.b=2&filter[c]=3&filter[d]=4&filter[e]=5", 200)})
	if !verdicts(out)[VerdictDeepFilter] {
		t.Fatalf("five distinct keys missed: %+v", out)
	}
	// An unclosed third bracket group is not nesting the
	// server accepted as a structure.
	out = Analyze([]models.Exchange{ex("alice", "GET",
		"https://x.test/search?filter[a][b][c=1", 200)})
	if verdicts(out)[VerdictDeepFilter] {
		t.Fatalf("unbalanced brackets counted as depth 3: %+v", out)
	}
}

func TestWave5CWildcardRegexSpellings(t *testing.T) {
	for _, q := range []string{
		"%5E.*", ".*$", ".*%3F", ".%2B%3F", "(%3Fs).*", "(%3Fi).*",
		"%5B%5Cs%5CS%5D*", "%5B%5Cs%5CS%5D%2B", "%5B%5E%5D*", "%25%25",
	} {
		out := Analyze([]models.Exchange{ex("alice", "GET", "https://x.test/search?q="+q, 200)})
		if !verdicts(out)[VerdictWildcard] {
			t.Errorf("q=%s: match-all missed: %+v", q, out)
		}
	}
	// A term that merely contains a wildcard shape is a
	// real search, as before.
	out := Analyze([]models.Exchange{ex("alice", "GET", "https://x.test/search?q=widget.*", 200)})
	if verdicts(out)[VerdictWildcard] {
		t.Fatalf("real term flagged wildcard: %+v", out)
	}
}
