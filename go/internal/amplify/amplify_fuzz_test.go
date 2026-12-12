package amplify

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func FuzzAnalyze(f *testing.F) {
	f.Add("POST", "https://api.example.test/graphql", 200,
		`[{"query":"{ a: verifyOtp }"},{"query":"{ b: verifyOtp }"}]`)
	f.Add("POST", "https://api.example.test/graphql", 200,
		`{"query":"mutation { a: verifyOtp b: verifyOtp c: verifyOtp }"}`)
	f.Add("GET", "https://api.example.test/graphql?query=%7B+a%3A+name+%7D", 200, ``)
	f.Add("POST", "https://api.example.test/items", 200,
		`[{"op":1},{"op":2},{"op":3},{"op":4},{"op":5},{"op":6},{"op":7},{"op":8},{"op":9},{"op":10}]`)
	f.Add("POST", "https://api.example.test/graphql", 400, `not json { a: name }`)
	f.Fuzz(func(t *testing.T, method, rawURL string, status int, body string) {
		if status < 100 || status > 599 {
			return
		}
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: method, URL: rawURL,
			Status: status, RequestBody: body,
		}})
		loudVerdicts := map[string]bool{
			VerdictSensitiveAlias: true, VerdictLargeBatch: true,
			VerdictManyAliases: true, VerdictRestArrayPack: true,
		}
		for i, e := range entries {
			// Templates are paths only: no query string or
			// fragment (which may carry the whole GraphQL
			// document) ever survives into one.
			if strings.ContainsAny(e.Template, "?#") {
				t.Fatalf("template carries query/fragment: %q", e.Template)
			}
			if e.MaxBatch < 0 || e.MaxAliases < 0 ||
				e.MaxSensitiveRepeats < 0 || e.MaxRestPack < 0 || e.Hits < 1 {
				t.Fatalf("negative maximum or hits: %+v", e)
			}
			if e.Loud != loudVerdicts[e.Verdict] {
				t.Fatalf("loud flag disagrees with verdict: %+v", e)
			}
			// The sensitive field is a field NAME only:
			// identifier-shaped or empty, never a value.
			if e.SensitiveField != "" && !identRe.MatchString(e.SensitiveField) {
				t.Fatalf("sensitive field not identifier-shaped: %q", e.SensitiveField)
			}
			if i > 0 {
				prev := entries[i-1]
				if prev.Loud != e.Loud && e.Loud {
					t.Fatalf("loud entry after quiet: %+v", entries)
				}
			}
		}

		// A sentinel riding in variables and in a string
		// literal argument must never reach Detail,
		// Template or SensitiveField.
		const sentinel = "SENTINEL-SECRET-VALUE"
		sentinelBody, _ := json.Marshal(map[string]any{
			"query": `mutation { a: verifyOtp(code: "` + sentinel + `") ` +
				`b: verifyOtp c: verifyOtp }`,
			"variables": map[string]any{"code": sentinel},
		})
		for _, e := range Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST",
			URL: "https://api.example.test/graphql", Status: 200,
			RequestBody: string(sentinelBody),
		}}) {
			if strings.Contains(e.Detail(), sentinel) ||
				strings.Contains(e.Template, sentinel) ||
				strings.Contains(e.SensitiveField, sentinel) {
				t.Fatalf("sentinel leaked: %+v / %s", e, e.Detail())
			}
		}
	})
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		switch i % 4 {
		case 0:
			exchanges = append(exchanges, models.Exchange{
				IdentityLabel: "alice", Method: "POST",
				URL: "https://api.example.test/graphql", Status: 200,
				RequestBody: batchBody(12, "{ me { id } }"),
			})
		case 1:
			exchanges = append(exchanges, models.Exchange{
				IdentityLabel: "bob", Method: "POST",
				URL: "https://api.example.test/graphql", Status: 200,
				RequestBody: gqlBody(aliasQuery("verifyOtp", 5)),
			})
		case 2:
			exchanges = append(exchanges, models.Exchange{
				IdentityLabel: "alice", Method: "POST",
				URL: fmt.Sprintf("https://api.example.test/items/%d", i), Status: 200,
				RequestBody: restPackBody(10, 0),
			})
		default:
			exchanges = append(exchanges, models.Exchange{
				IdentityLabel: "carol", Method: "GET",
				URL: "https://api.example.test/graphql?query=%7B+me+%7B+id+%7D+%7D", Status: 200,
			})
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(exchanges)
	}
}
