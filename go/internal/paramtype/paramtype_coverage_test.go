package paramtype

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening (2026-12-12 extra): every Detail
// sentence, template collapsing, JSON families and sort
// tiebreaks pinned directly.

func TestDetailEveryVerdict(t *testing.T) {
	for _, verdict := range []string{
		VerdictOperatorObject, VerdictMultiType,
		VerdictArrayParam, VerdictObjectParam, VerdictRefused,
	} {
		e := Entry{Template: "/orders", Method: "GET", Param: "id",
			Verdict: verdict, Identities: []string{"alice"},
			Hits: 1, Statuses: []int{200}, Families: []string{"scalar", "array"}}
		if d := e.Detail(); !strings.Contains(d, "/orders") || !strings.Contains(d, "id") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}

func TestTemplateCollapsing(t *testing.T) {
	cases := map[string]string{
		"https://api.example.test/orders/42":                                   "/orders/{id}",
		"https://api.example.test/orders/550e8400-e29b-41d4-a716-446655440000": "/orders/{id}",
		"https://api.example.test/orders;jsessionid=ABC":                       "/orders",
		"https://api.example.test/":                                            "/",
		"://bad":                                                               "/",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestJSONFamilies(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/x", RequestBody: `{"a":1,"b":"s","c":true,"d":null,"e":[],"f":{}}`},
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL: "https://api.example.test/x", RequestBody: `{"a":"1","b":2,"c":"yes","d":0,"e":{},"f":[]}`},
	})
	multi := 0
	for _, e := range entries {
		if e.Verdict == VerdictMultiType {
			multi++
		}
	}
	if multi != 6 {
		t.Fatalf("multi-type entries = %d: %+v", multi, entries)
	}
}

func TestSortTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/b?x[$ne]=1"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/b?x[$ne]=1"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/a?y[$ne]=1"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/a?x[$ne]=1"},
		{IdentityLabel: "alice", Method: "GET", Status: 400,
			URL: "https://api.example.test/a?x[$ne]=1"},
	})
	if len(entries) != 5 {
		t.Fatalf("entries = %+v", entries)
	}
	if !entries[0].Loud || entries[4].Loud {
		t.Fatalf("sort = %+v", entries)
	}
	if entries[0].Template != "/a" || entries[0].Param != "x" {
		t.Fatalf("first = %+v", entries[0])
	}
}
