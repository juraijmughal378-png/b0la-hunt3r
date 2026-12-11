package searchfilter

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Detail's deep-filter
// (depth form) and wildcard sentences, add's first-param
// capture, Analyze's unparseable-URL skip, the sort's
// template/method tiebreaks, and templateOf's
// unparseable URL.
func TestDetailEveryVerdict(t *testing.T) {
	cases := []struct {
		entry Entry
		want  string
	}{
		{Entry{Template: "/v1/search", Method: "GET", Verdict: VerdictEndpoint, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}, "search-shaped endpoint served"},
		{Entry{Template: "/v1/search", Method: "GET", Verdict: VerdictDeepFilter, MaxDepth: 3, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}, "filter nested 3 levels deep"},
		{Entry{Template: "/v1/search", Method: "GET", Verdict: VerdictDeepFilter, MaxFilters: 5, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}, "5 distinct filter keys"},
		{Entry{Template: "/v1/search", Method: "GET", Verdict: VerdictSort, Param: "sort", Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}, "sort parameter \"sort\" served"},
		{Entry{Template: "/v1/search", Method: "GET", Verdict: VerdictWildcard, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}, "wildcard or empty search term served"},
		{Entry{Template: "/v1/search", Method: "GET", Verdict: "not_a_verdict", Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}, "1 hit(s)"},
	}
	for _, tc := range cases {
		if got := tc.entry.Detail(); !strings.Contains(got, tc.want) {
			t.Errorf("Detail(%s) = %q, want %q", tc.entry.Verdict, got, tc.want)
		}
	}
}

func TestAddKeepsFirstParam(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/search?filter[a][b][c]=x", 200),
		ex("alice", "GET", "https://api.example.test/v1/search?filter[x][y][z]=w", 200),
	})
	var deep *Entry
	for i := range entries {
		if entries[i].Verdict == VerdictDeepFilter {
			deep = &entries[i]
		}
	}
	if deep == nil {
		t.Fatalf("no deep-filter entry: %+v", entries)
	}
	if deep.Param != "filter[a][b][c]" {
		t.Fatalf("Param = %q, want the first deep param", deep.Param)
	}
	if deep.Hits != 2 || deep.MaxDepth != 3 {
		t.Fatalf("deep entry = %+v", deep)
	}
}

func TestAnalyzeSkipsUnparseableURL(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "://bad url", 200),
		ex("alice", "GET", "https://api.example.test/v1/search?q=hi", 200),
	})
	if len(entries) != 1 || entries[0].Template != "/v1/search" {
		t.Fatalf("entries = %+v, want only the parseable one", entries)
	}
}

func TestSortTemplateAndMethodTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/zsearch?q=hi", 200),
		ex("alice", "GET", "https://api.example.test/v1/asearch?q=hi", 200),
		// Lowercase method passes the GET filter but is
		// kept as sent: "GET" sorts before "get".
		ex("alice", "get", "https://api.example.test/v1/asearch?q=hi", 200),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3: %+v", len(entries), entries)
	}
	if entries[0].Template != "/v1/asearch" || entries[0].Method != "GET" {
		t.Fatalf("first = %s %s", entries[0].Method, entries[0].Template)
	}
	if entries[1].Template != "/v1/asearch" || entries[1].Method != "get" {
		t.Fatalf("second = %s %s", entries[1].Method, entries[1].Template)
	}
	if entries[2].Template != "/v1/zsearch" {
		t.Fatalf("third = %s", entries[2].Template)
	}
}

func TestTemplateOfUnparseable(t *testing.T) {
	if got := templateOf("://bad url"); got != "/" {
		t.Fatalf("unparseable = %q, want /", got)
	}
}
