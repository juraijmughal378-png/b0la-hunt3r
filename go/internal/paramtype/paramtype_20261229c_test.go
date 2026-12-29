package paramtype

import (
	"encoding/json"
	"fmt"
	"net/url"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass (encoded JSON): an operator object
// inside a string-encoded JSON value — a JSON body field
// ({"id":"{\"$ne\":…}"}) or an embedded-JSON query value
// (?id={"$ne":…}) — is the same NoSQL smuggling shape the
// plain object spelling already judges; the encoded form
// read as a plain string / embedded-json sighting only.
func TestParamtype20261229cEncodedJSONOperatorObject(t *testing.T) {
	fakeID := 1000 + 42
	inner, _ := json.Marshal(map[string]int{"$ne": fakeID})
	body, _ := json.Marshal(map[string]string{"id": string(inner)})
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/login",
			RequestBody: string(body)},
	})
	if e, ok := verdicts(entries)[VerdictOperatorObject+" id"]; !ok || !e.Loud {
		t.Errorf("encoded body %s entries=%+v, want loud operator verdict for id", body, entries)
	}
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/users?id=" + url.QueryEscape(string(inner))},
	})
	if e, ok := verdicts(entries)[VerdictOperatorObject+" id"]; !ok || !e.Loud {
		t.Errorf("embedded query entries=%+v, want loud operator verdict for id", entries)
	}
	// Positive control: the plain object spelling still flags.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/login",
			RequestBody: fmt.Sprintf(`{"id":{"$ne":%d}}`, fakeID)},
	})
	if _, ok := verdicts(entries)[VerdictOperatorObject+" id"]; !ok {
		t.Fatalf("plain control entries=%+v, want operator verdict", entries)
	}
	// Benign controls: encoded plain objects stay quiet.
	benignInner, _ := json.Marshal(map[string]int{"value": fakeID})
	benignBody, _ := json.Marshal(map[string]string{"id": string(benignInner)})
	for _, ex := range []models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/profile",
			RequestBody: string(benignBody)},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/users?id=" + url.QueryEscape(string(benignInner))},
	} {
		if _, ok := verdicts(Analyze([]models.Exchange{ex}))[VerdictOperatorObject+" id"]; ok {
			t.Errorf("benign encoded object flagged operator: %+v", ex)
		}
	}
}
