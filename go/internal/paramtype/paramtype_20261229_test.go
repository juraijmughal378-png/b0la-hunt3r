package paramtype

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: an operator object smuggled through a JSON
// body ({"id":{"$ne":...}}, the classic NoSQL injection
// shape) was invisible: jsonObservations recorded only
// "json-object", which on its own produces no entry, while
// the same shape in the query (id[$ne]=...) is the loud
// operator verdict. A root operator key ({"$where":...})
// was likewise just a plain field.
func TestParamtype20261229JSONOperatorObject(t *testing.T) {
	fakeID := 1000 + 42
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/login",
			RequestBody: fmt.Sprintf(`{"id":{"$ne":%d}}`, fakeID)},
	})
	by := verdicts(entries)
	e, ok := by[VerdictOperatorObject+" id"]
	if !ok || !e.Loud {
		t.Fatalf("JSON operator object entries=%+v, want loud operator verdict for id", entries)
	}

	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/login",
			RequestBody: `{"$where":"sleep(1)"}`},
	})
	if _, ok := verdicts(entries)[VerdictOperatorObject+" $where"]; !ok {
		t.Fatalf("root $where entries=%+v, want operator verdict", entries)
	}

	// A refused JSON operator is validation working, the
	// same quiet refused verdict as the query shape.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 400,
			URL:         "https://api.example.test/login",
			RequestBody: fmt.Sprintf(`{"id":{"$ne":%d}}`, fakeID)},
	})
	if _, ok := verdicts(entries)[VerdictRefused+" id"]; !ok {
		t.Fatalf("refused JSON operator entries=%+v, want refused verdict", entries)
	}

	// Benign controls: a plain nested object field stays
	// quiet on its own, and number-vs-plain-object is
	// still multi-type, not an operator claim.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/profile",
			RequestBody: `{"profile":{"name":"alice"}}`},
	})
	if len(entries) != 0 {
		t.Fatalf("plain nested object entries=%+v, want quiet", entries)
	}
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/orders",
			RequestBody: fmt.Sprintf(`{"id":%d}`, fakeID)},
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL:         "https://api.example.test/orders",
			RequestBody: `{"id":{"value":42}}`},
	})
	by = verdicts(entries)
	if _, ok := by[VerdictMultiType+" id"]; !ok {
		t.Fatalf("number/object entries=%+v, want multi-type", entries)
	}
	if _, ok := by[VerdictOperatorObject+" id"]; ok {
		t.Fatalf("plain object flagged operator: %+v", entries)
	}

	// Positive control: the query spelling still flags.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/users?id[$ne]=1"},
	})
	if _, ok := verdicts(entries)[VerdictOperatorObject+" id"]; !ok {
		t.Fatalf("query operator entries=%+v, want operator verdict", entries)
	}
}
