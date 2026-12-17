package bulk

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 45: camelCase ids properties, OpenAPI 3.1 type
// arrays, requestBody $refs, root sibling, batch shapes.

func wave45Spec(t *testing.T, paths string) map[string]any {
	t.Helper()
	return parseSpec(t, `{"openapi":"3.1.0","info":{"title":"t","version":"1"},
	 "paths":{`+paths+`},
	 "components":{"securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer"}},
	   "requestBodies":{"Batch":{"content":{"application/json":{"schema":
	     {"type":"object","properties":{"ids":{"type":"array","items":{"type":"integer"}}}}}}}}}}`)
}

func TestWave45CamelCaseIDsProperty(t *testing.T) {
	for _, prop := range []string{"userIds", "documentIds", "Ids", "user_ids", "ids"} {
		spec := wave45Spec(t, `"/api/users/batch":{"post":{"security":[],
		  "requestBody":{"content":{"application/json":{"schema":{"type":"object",
		   "properties":{"`+prop+`":{"type":"array","items":{"type":"integer"}}}}}}},
		  "responses":{"200":{"description":"ok"}}}},
		 "/api/users/{id}":{"get":{"security":[{"bearerAuth":[]}],
		  "responses":{"200":{"description":"ok"}}}}`)
		got := Analyze(spec, nil)
		if len(got) != 1 || got[0].Shape != ShapeIDsProperty || got[0].AuthVerdict != AuthWeaker {
			t.Fatalf("prop %s: %+v", prop, got)
		}
	}
	// Lookalikes stay quiet: no capital-I boundary, not an ID array.
	for _, prop := range []string{"valids", "grids", "userids", "names"} {
		spec := wave45Spec(t, `"/api/users/batch":{"post":{"security":[],
		  "requestBody":{"content":{"application/json":{"schema":{"type":"object",
		   "properties":{"`+prop+`":{"type":"array","items":{"type":"integer"}}}}}}},
		  "responses":{"200":{"description":"ok"}}}}`)
		if got := Analyze(spec, nil); len(got) != 0 {
			t.Fatalf("lookalike prop %s flagged: %+v", prop, got)
		}
	}
}

func TestWave45TypeArrayItems(t *testing.T) {
	spec := wave45Spec(t, `"/api/users/batch":{"post":{"security":[],
	  "requestBody":{"content":{"application/json":{"schema":{"type":"array",
	   "items":{"type":["integer","null"]}}}}},
	  "responses":{"200":{"description":"ok"}}}}`)
	got := Analyze(spec, nil)
	if len(got) != 1 || got[0].ItemKind != ItemIDScalars {
		t.Fatalf("3.1 type-array items: %+v", got)
	}
	spec = wave45Spec(t, `"/api/users/batch":{"post":{"security":[],
	  "requestBody":{"content":{"application/json":{"schema":{"type":["object","null"],
	   "properties":{"ids":{"type":["array","null"],"items":{"type":["string","null"]}}}}}}},
	  "responses":{"200":{"description":"ok"}}}}`)
	got = Analyze(spec, nil)
	if len(got) != 1 || got[0].Shape != ShapeIDsProperty {
		t.Fatalf("3.1 type-array schema/prop: %+v", got)
	}
	// Boolean items are data, not IDs.
	spec = wave45Spec(t, `"/api/users/batch":{"post":{"security":[],
	  "requestBody":{"content":{"application/json":{"schema":{"type":"array",
	   "items":{"type":"boolean"}}}}},
	  "responses":{"200":{"description":"ok"}}}}`)
	if got := Analyze(spec, nil); len(got) != 0 {
		t.Fatalf("boolean items flagged: %+v", got)
	}
}

func TestWave45RequestBodyRef(t *testing.T) {
	spec := wave45Spec(t, `"/api/users/batch":{"post":{"security":[],
	  "requestBody":{"$ref":"#/components/requestBodies/Batch"},
	  "responses":{"200":{"description":"ok"}}}},
	 "/api/users/{id}":{"get":{"security":[{"bearerAuth":[]}],
	  "responses":{"200":{"description":"ok"}}}}`)
	got := Analyze(spec, nil)
	if len(got) != 1 || got[0].Shape != ShapeIDsProperty || got[0].AuthVerdict != AuthWeaker {
		t.Fatalf("requestBody $ref: %+v", got)
	}
	// Dangling ref stays quiet, no crash.
	spec = wave45Spec(t, `"/api/users/batch":{"post":{"security":[],
	  "requestBody":{"$ref":"#/components/requestBodies/Missing"},
	  "responses":{"200":{"description":"ok"}}}}`)
	if got := Analyze(spec, nil); len(got) != 0 {
		t.Fatalf("dangling ref flagged: %+v", got)
	}
}

func TestWave45RootSiblingAndPrefix(t *testing.T) {
	spec := wave45Spec(t, `"/batch":{"post":{"security":[],
	  "requestBody":{"content":{"application/json":{"schema":{"type":"array",
	   "items":{"type":"integer"}}}}},
	  "responses":{"200":{"description":"ok"}}}},
	 "/{id}":{"get":{"security":[{"bearerAuth":[]}],
	  "responses":{"200":{"description":"ok"}}}}`)
	got := Analyze(spec, nil)
	if len(got) != 1 || got[0].Sibling == nil || got[0].AuthVerdict != AuthWeaker {
		t.Fatalf("root bulk sibling: %+v", got)
	}
	// Prefix boundary: /doc/batch must not adopt /docs/{id}.
	spec = wave45Spec(t, `"/doc/batch":{"post":{"security":[],
	  "requestBody":{"content":{"application/json":{"schema":{"type":"array",
	   "items":{"type":"integer"}}}}},
	  "responses":{"200":{"description":"ok"}}}},
	 "/docs/{id}":{"get":{"security":[{"bearerAuth":[]}],
	  "responses":{"200":{"description":"ok"}}}}`)
	got = Analyze(spec, nil)
	if len(got) != 1 || got[0].AuthVerdict != AuthNoSibling {
		t.Fatalf("prefix lookalike adopted: %+v", got)
	}
}

func TestWave45BatchSizeAndDeterminism(t *testing.T) {
	cases := map[string]int{
		`{"userIds":[1,2,3]}`:        3,
		`{"ids":[1,2]}`:              2,
		`{"ids":["a","b"]}`:          2,
		`{"valids":[1,2,3]}`:         0,
		`{"ids":[1,null,3]}`:         0,
		`{"ids":[[1],[2]]}`:          0,
		`[{"id":1},{"id":2}]`:        2,
		`[{"id":1},{"name":"x"}]`:    0,
		`{"nested":{"ids":[1,2,3]}}`: 3,
		``:                           0,
		`not json`:                   0,
	}
	for body, want := range cases {
		if got := batchSize(body); got != want {
			t.Fatalf("batchSize(%s)=%d want %d", body, got, want)
		}
	}
	// Deeply nested body: bounded, no stack blowup.
	deep := strings.Repeat(`{"a":`, 5000) + `{"ids":[1,2]}` + strings.Repeat(`}`, 5000)
	_ = batchSize(deep)
	// Determinism + Detail carries no recorded values.
	spec := parseSpec(t, baseSpec)
	in := []models.Exchange{
		ex("alice", "POST", "https://api.example.test/api/documents/batch", 200, `{"document_ids":[111,222]}`),
		ex("bob", "PUT", "https://api.example.test/api/orders/bulk-update", 403, `[{"id":333}]`),
	}
	a, b := Analyze(spec, in), Analyze(spec, []models.Exchange{in[1], in[0]})
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("order changed output:\n%+v\n%+v", a, b)
	}
	for _, op := range a {
		if strings.Contains(op.Detail(), "111") || strings.Contains(op.Detail(), "333") {
			t.Fatalf("detail leaks recorded IDs: %q", op.Detail())
		}
	}
}
