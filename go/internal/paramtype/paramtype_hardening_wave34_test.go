package paramtype

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 34 (2026-12-17): cross-transport
// families are not comparable, identity/method/param
// padding must not split aggregation or inject detail
// lines, secret-shaped parameter names fold, and
// non-form bodies must not be read as form data.

func TestWave34CrossTransportNotMulti(t *testing.T) {
	quiet := [][]models.Exchange{
		{{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/x?id=42", RequestBody: `{"id":42}`}},
		{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL: "https://api.example.test/x", RequestBody: "id=42"},
			{IdentityLabel: "bob", Method: "POST", Status: 200,
				URL: "https://api.example.test/x", RequestBody: `{"id":"42"}`},
		},
	}
	for _, exchanges := range quiet {
		for _, e := range Analyze(exchanges) {
			if e.Loud {
				t.Errorf("cross-transport loud: %+v", e)
			}
		}
	}
	loud := [][]models.Exchange{
		{
			{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://api.example.test/x?id=42"},
			{IdentityLabel: "bob", Method: "GET", Status: 200, URL: "https://api.example.test/x?id[value]=42"},
		},
		{
			{IdentityLabel: "alice", Method: "POST", Status: 200, URL: "https://api.example.test/x", RequestBody: `{"id":42}`},
			{IdentityLabel: "bob", Method: "POST", Status: 200, URL: "https://api.example.test/x", RequestBody: `{"id":"42"}`},
		},
	}
	for _, exchanges := range loud {
		found := false
		for _, e := range Analyze(exchanges) {
			if e.Verdict == VerdictMultiType && e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("same-transport multi-type missed: %+v", Analyze(exchanges))
		}
	}
}

func TestWave34AggregationNormalisation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " get ", Status: 200,
			URL: "https://api.example.test/%0Afake?id[$ne]=1"},
		{IdentityLabel: "alice\nFAKE", Method: "G ET", Status: 201,
			URL: "https://api.example.test/fake?id[$ne]=1"},
		{IdentityLabel: "alice\u200b", Method: "GET", Status: 200,
			URL: "https://api.example.test/fake?id[$ne]=1"},
	})
	if len(entries) != 1 {
		t.Fatalf("padding split aggregation: %+v", entries)
	}
	e := entries[0]
	if e.Hits != 3 || e.Method != "GET" || len(e.Identities) != 1 ||
		e.Identities[0] != "alice" {
		t.Fatalf("normalisation: %+v", e)
	}
	if strings.ContainsAny(e.Template+e.Detail(), "\n\r") {
		t.Fatalf("control reached template/detail: %q %q", e.Template, e.Detail())
	}
	entries = Analyze(hardURL("https://api.example.test/x?id%0AFAKE[$ne]=1"))
	if len(entries) != 1 || strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("param injection: %+v", entries)
	}
	for _, name := range []string{"507f1f77bcf86cd799439011", "550e8400-e29b-41d4-a716-446655440000"} {
		entries = Analyze(hardURL("https://api.example.test/x?" + name + "[$ne]=1"))
		if len(entries) != 1 || strings.Contains(entries[0].Param+entries[0].Detail(), name) {
			t.Fatalf("param name leaked: %+v", entries)
		}
	}
}

func TestWave34NonFormBodiesQuiet(t *testing.T) {
	for _, body := range []string{
		`[{"note":"id[$ne]=1"}]`,
		`<x>id[$ne]=1</x>`,
		`  [{"note":"id[$ne]=1"}]`,
		"\ufeff<x>id[$ne]=1</x>",
	} {
		entries := Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "POST", Status: 200, URL: "https://api.example.test/x",
			RequestBody: body}})
		if len(entries) != 0 {
			t.Errorf("non-form body %q read as form: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice",
		Method: "POST", Status: 200, URL: "https://api.example.test/x",
		RequestBody: "id[$ne]=1"}})
	if _, ok := verdicts(entries)[VerdictOperatorObject+" id"]; !ok {
		t.Fatalf("form operator missed: %+v", entries)
	}
}

func TestWave34EmptyAndHugeParams(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/x", RequestBody: `{"":1}`},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/x", RequestBody: `{"":"s"}`},
	})
	if len(entries) != 0 {
		t.Fatalf("empty key judged: %+v", entries)
	}
	huge := strings.Repeat("a", 5000)
	entries = Analyze(hardURL("https://api.example.test/x?" + huge + "[$ne]=1"))
	if len(entries) != 1 || strings.Contains(entries[0].Detail(), huge) ||
		len(entries[0].Param) > 80 {
		t.Fatalf("huge param not folded: %+v", entries)
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil: %+v", got)
	}
}

func TestWave34DeterminismAndLookalikes(t *testing.T) {
	for _, url := range []string{
		"https://api.example.test/x?q=%5B%24ne%5D",
		"https://api.example.test/x?id=1#frag[$ne]=1",
	} {
		if entries := Analyze(hardURL(url)); len(entries) != 0 {
			t.Errorf("lookalike %s flagged: %+v", url, entries)
		}
	}
	a := []models.Exchange{
		{IdentityLabel: "bob", Method: "GET", Status: 200, URL: "https://api.example.test/b?y[$ne]=1"},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://api.example.test/a?x[]=1"},
		{IdentityLabel: "alice", Method: "POST", Status: 200, URL: "https://api.example.test/a", RequestBody: `{"id":1}`},
		{IdentityLabel: "bob", Method: "POST", Status: 200, URL: "https://api.example.test/a", RequestBody: `{"id":"1"}`},
	}
	b := []models.Exchange{a[3], a[2], a[1], a[0]}
	if first, second := Analyze(a), Analyze(b); !reflect.DeepEqual(first, second) {
		t.Fatalf("reorder changed output:\n%+v\n%+v", first, second)
	}
}
