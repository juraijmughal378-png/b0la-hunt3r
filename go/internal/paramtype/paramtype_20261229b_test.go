package paramtype

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass (nested wrapper): an operator object
// nested one level deeper — inside an array
// ({"id":[{"$ne":…}]}) or a wrapper object
// ({"filter":{"id":{"$ne":…}}}) — is the same NoSQL smuggling
// shape the direct {"id":{"$ne":…}} spelling now judges, and
// the query spelling id[foo][$ne]= already counts nested.
func TestParamtype20261229bNestedJSONOperatorObject(t *testing.T) {
	fakeID := 1000 + 42
	for _, tc := range []struct{ body, param string }{
		{fmt.Sprintf(`{"id":[{"$ne":%d}]}`, fakeID), "id"},
		{fmt.Sprintf(`{"filter":{"id":{"$ne":%d}}}`, fakeID), "filter"},
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL:         "https://api.example.test/login",
				RequestBody: tc.body},
		})
		e, ok := verdicts(entries)[VerdictOperatorObject+" "+tc.param]
		if !ok || !e.Loud {
			t.Errorf("body %s entries=%+v, want loud operator verdict for %s",
				tc.body, entries, tc.param)
		}
	}
	// Positive control: the direct spelling still flags.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/login",
			RequestBody: fmt.Sprintf(`{"id":{"$ne":%d}}`, fakeID)},
	})
	if _, ok := verdicts(entries)[VerdictOperatorObject+" id"]; !ok {
		t.Fatalf("direct control entries=%+v, want operator verdict", entries)
	}
	// Benign controls: plain nested objects/arrays with no
	// operator key stay quiet.
	for _, body := range []string{
		`{"filter":{"status":"open"}}`,
		`{"id":[{"value":42}]}`,
	} {
		entries = Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL:         "https://api.example.test/profile",
				RequestBody: body},
		})
		if _, ok := verdicts(entries)[VerdictOperatorObject+" id"]; ok {
			t.Errorf("body %s flagged operator: %+v", body, entries)
		}
		if _, ok := verdicts(entries)[VerdictOperatorObject+" filter"]; ok {
			t.Errorf("body %s flagged operator: %+v", body, entries)
		}
	}
}
