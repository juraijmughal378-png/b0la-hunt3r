package graphql

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyzeNeverLeaksValues pins the value-free invariant:
// object-ID variable values and response data values are
// counted and categorised, never copied into an entry.
// Field/variable *names* are reported by design, so the
// canary lives only in value positions (variables and the
// fixed response wrapper), never in the fuzzed query text.
func FuzzAnalyzeNeverLeaksValues(f *testing.F) {
	f.Add("query { user(id: 42) { id email } }", `{"data":{"user":{"id":42}}}`, 200)
	f.Add("mutation { updateUser { id } }", `{"errors":[{"message":"nope"}]}`, 200)
	f.Add("{ __schema { types { name } } }", `{"data":{"__schema":{}}}`, 200)
	f.Add("", "not json", 500)
	f.Fuzz(func(t *testing.T, query, response string, status int) {
		body, err := json.Marshal(map[string]any{
			"query": query,
			"variables": map[string]any{
				"id":    "canary-secret-id",
				"token": "canary-secret",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		exchange := func(label string) models.Exchange {
			return models.Exchange{
				IdentityLabel: label, Method: "POST", Status: status,
				URL:          "http://lab.example.test/graphql",
				RequestBody:  string(body),
				ResponseBody: response,
			}
		}
		entries := Analyze([]models.Exchange{exchange("alice"), exchange("bob")})
		for _, e := range entries {
			reported := strings.Join([]string{
				e.Detail(), e.Endpoint, e.RootField,
				strings.Join(e.IDVariables, ","),
				strings.Join(e.SensitiveFields, ","),
			}, " ")
			if strings.Contains(reported, "canary-secret") {
				t.Fatalf("value leaked: %s", reported)
			}
		}
	})
}
