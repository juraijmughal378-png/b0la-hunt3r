package bulk

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 11 fuzz target (2026-12-10): bulk had no fuzz
// target. Invariants: Analyze over an arbitrary spec
// document and arbitrary recorded bodies never panics and
// is deterministic; every verdict/shape/item-kind comes
// from the module's closed sets; a planted canary riding
// in request bodies and exchange URLs never reaches a
// Detail line (details name spec paths only); and the
// spec input is not mutated.
func FuzzAnalyzeNeverLeaksBodyValues(f *testing.F) {
	f.Add([]byte(baseSpec), `{"document_ids":[1,2,3]}`)
	f.Add([]byte(`{}`), "")
	f.Add([]byte(`{"paths":{"/api/x/batch":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Loop"}}}},"responses":{"200":{}}}}},"components":{"schemas":{"Loop":{"$ref":"#/components/schemas/Loop"}}}}`), `{"ids":["a"]}`)
	f.Add([]byte(`not json`), `[{"id":1},{"id":2}]`)
	const canary = "canary-bulk-value-41d8"
	f.Fuzz(func(t *testing.T, specJSON []byte, body string) {
		if len(specJSON) > 8192 {
			specJSON = specJSON[:8192]
		}
		if len(body) > 4096 {
			body = body[:4096]
		}
		var spec map[string]any
		if err := json.Unmarshal(specJSON, &spec); err != nil || spec == nil {
			// Unparseable specs are the loader's problem;
			// Analyze still gets exercised on an empty one.
			spec = map[string]any{}
		}
		before, err := json.Marshal(spec)
		if err != nil {
			t.Fatalf("marshal spec: %v", err)
		}
		exchanges := []models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL:         "https://api.example.test/api/documents/batch?k=" + canary,
				RequestBody: body + canary},
			{IdentityLabel: "bob", Method: "PUT", Status: 207,
				URL:         "https://api.example.test/api/orders/bulk-update",
				RequestBody: `{"ids":["` + canary + `"]}`},
			{IdentityLabel: "alice", Method: "POST", Status: 403,
				URL:         "https://api.example.test/api/documents/batch",
				RequestBody: `{"document_ids":[1,2]}`},
		}
		first := Analyze(spec, exchanges)
		second := Analyze(spec, exchanges)
		if len(first) != len(second) {
			t.Fatalf("Analyze not deterministic: %d vs %d ops", len(first), len(second))
		}
		for i, op := range first {
			if op.Detail() != second[i].Detail() ||
				op.AuthVerdict != second[i].AuthVerdict ||
				op.Visibility != second[i].Visibility {
				t.Fatalf("op %d differs between runs: %+v vs %+v", i, op, second[i])
			}
			if strings.Contains(op.Detail(), canary) {
				t.Fatalf("canary leaked into detail: %q", op.Detail())
			}
			switch op.Shape {
			case ShapeArrayBody, ShapeIDsProperty:
			default:
				t.Fatalf("shape %q outside closed set", op.Shape)
			}
			switch op.ItemKind {
			case ItemIDScalars, ItemIDObjects:
			default:
				t.Fatalf("item kind %q outside closed set", op.ItemKind)
			}
			switch op.AuthVerdict {
			case AuthMatches, AuthWeaker, AuthStronger, AuthNoSibling:
			default:
				t.Fatalf("auth verdict %q outside closed set", op.AuthVerdict)
			}
			switch op.Visibility {
			case VisibilityVisible, VisibilityUnverifiable, VisibilityUnexercised:
			default:
				t.Fatalf("visibility %q outside closed set", op.Visibility)
			}
			if op.Hits < 0 || op.MaxBatch < 0 {
				t.Fatalf("negative counts: %+v", op)
			}
		}
		after, err := json.Marshal(spec)
		if err != nil {
			t.Fatalf("marshal spec after: %v", err)
		}
		if string(before) != string(after) {
			t.Fatal("Analyze mutated its spec input")
		}
	})
}
