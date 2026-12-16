package paramtype

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict+" "+e.Param] = e
	}
	return out
}

func TestOperatorObjectServedLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/users?id[$ne]=1"},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOperatorObject || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestMultiTypeQuery(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders?id=42"},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders?id[value]=42"},
	})
	by := verdicts(entries)
	e, ok := by[VerdictMultiType+" id"]
	if !ok || !e.Loud || len(e.Families) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	// Multi-type subsumes the quiet object inventory.
	if _, ok := by[VerdictObjectParam+" id"]; ok {
		t.Fatalf("object inventory duplicated: %+v", entries)
	}
}

func TestMultiTypeJSON(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/pay", RequestBody: `{"amount": 100}`},
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL: "https://api.example.test/pay", RequestBody: `{"amount": "100"}`},
	})
	by := verdicts(entries)
	if e, ok := by[VerdictMultiType+" amount"]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSingleFamilyQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/search?tags[]=a&tags[]=b&filter[name]=x"},
	})
	by := verdicts(entries)
	if _, ok := by[VerdictArrayParam+" tags"]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictObjectParam+" filter"]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("quiet inventory loud: %+v", e)
		}
	}
}

func TestRefusedShapesQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 400,
			URL: "https://api.example.test/users?id[$gt]=0"},
		{IdentityLabel: "alice", Method: "GET", Status: 422,
			URL: "https://api.example.test/orders?id[]=1"},
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictRefused || e.Loud {
			t.Fatalf("entry = %+v", e)
		}
	}
}

func TestPlainScalarNoSignal(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders?id=42&page=2"},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/pay", RequestBody: `{"amount": 100}`},
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestFormBodyFamilies(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/login", RequestBody: "user=alice&pass=x"},
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL: "https://api.example.test/login", RequestBody: "user[name]=bob&pass=y"},
	})
	by := verdicts(entries)
	if _, ok := by[VerdictMultiType+" user"]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestClassifyName(t *testing.T) {
	cases := map[string][2]string{
		"id":          {"id", "scalar"},
		"id[]":        {"id", "array"},
		"id[0]":       {"id", "array"},
		"id[name]":    {"id", "object"},
		"id[$ne]":     {"id", "operator"},
		"id[$NE]":     {"id", "object"}, // wave 12: operators are case-sensitive
		"a[b][c]":     {"a", "object"},
		"[0]":         {"", ""},
		"id[unclosed": {"id", "scalar"},
	}
	for name, want := range cases {
		base, family := classifyName(name)
		if base != want[0] || family != want[1] {
			t.Fatalf("classifyName(%q) = %q,%q want %q,%q", name, base, family, want[0], want[1])
		}
	}
}
