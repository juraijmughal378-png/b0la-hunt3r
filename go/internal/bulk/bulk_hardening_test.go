package bulk

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. Four tests encode the
// documented contract and FAIL against the current
// implementation (bugs reported to the parent, not fixed
// here):
//
//   - TestHardeningBareArrayBodyMaxBatch: a bare-array
//     request body — the array-body shape's own recorded
//     form — counts as batch size 0, so MaxBatch always
//     under-reports for array-body operations.
//   - TestHardeningTwoIDsPropertiesDeterministic: an
//     object schema with two ids/*_ids properties of
//     different item kinds yields a nondeterministic
//     ItemKind (map iteration in bulkShapeOf).
//   - TestHardeningNonJSONMediaDeterministic: with no
//     application/json content and two other media types,
//     whether the operation is bulk at all is
//     nondeterministic (map iteration in
//     requestBodySchema's fallback).
//   - TestHardeningIDsPropertyRefResolved: an ids
//     property whose schema is a $ref to an array schema
//     is missed, although $ref resolution is documented
//     and items-level $refs are resolved.
//
// Everything else pins documented behaviour: empty/nil
// inputs, determinism and input immutability on ordinary
// specs, batch-size shapes, visibility status boundaries,
// hit matching, sibling selection, the auth-rank matrix,
// shape variants, $ref cycles, and Detail() not leaking
// recorded values.

func hardeningBulkSpec(t *testing.T, bulkPath, bulkMethod, schema, siblingPath string) map[string]any {
	t.Helper()
	sibling := ""
	if siblingPath != "" {
		sibling = fmt.Sprintf(`,%q:{"get":{"responses":{"200":{"description":"ok"}}}}`, siblingPath)
	}
	return parseSpec(t, fmt.Sprintf(`{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {%q: {%q: {
	    "requestBody": {"content": {"application/json": {"schema": %s}}},
	    "responses": {"200": {"description": "ok"}}}}%s}
	}`, bulkPath, bulkMethod, schema, sibling))
}

const hardeningIDsSchema = `{"type":"object","properties":{"ids":{"type":"array","items":{"type":"integer"}}}}`

func TestHardeningEmptyAndNilInputs(t *testing.T) {
	if got := Analyze(nil, nil); got == nil || len(got) != 0 {
		t.Fatalf("Analyze(nil, nil) = %v, want non-nil empty", got)
	}
	exchanges := []models.Exchange{
		ex("alice", "POST", "http://lab/api/documents/batch", 200, `{"ids":[1,2]}`),
	}
	if got := Analyze(nil, exchanges); len(got) != 0 {
		t.Fatalf("Analyze(nil, exchanges) = %v, want empty", got)
	}
	for name, spec := range map[string]map[string]any{
		"no paths":       {},
		"paths wrong":    {"paths": "nope"},
		"path item junk": {"paths": map[string]any{"/api/x/batch": "nope"}},
		"op junk":        {"paths": map[string]any{"/api/x/batch": map[string]any{"post": "nope"}}},
	} {
		if got := Analyze(spec, exchanges); len(got) != 0 {
			t.Fatalf("%s: got %v, want empty", name, got)
		}
	}
	// Nil and empty exchange slices agree.
	spec := parseSpec(t, baseSpec)
	if a, b := Analyze(spec, nil), Analyze(spec, []models.Exchange{}); !reflect.DeepEqual(a, b) {
		t.Fatalf("nil vs empty exchanges differ:\n%+v\n%+v", a, b)
	}
}

func TestHardeningDeterministicAndInputsUnmutated(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	exchanges := []models.Exchange{
		ex("alice", "POST", "http://lab/api/documents/batch", 207, `{"document_ids":[1,2,3]}`),
		ex("bob", "PUT", "http://lab/api/orders/bulk-update", 403, `{"items":[{"id":1}]}`),
		ex("alice", "GET", "http://lab/api/documents/42", 200, ""),
	}
	specBefore, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal spec: %v", err)
	}
	exBefore, err := json.Marshal(exchanges)
	if err != nil {
		t.Fatalf("marshal exchanges: %v", err)
	}
	first := Analyze(spec, exchanges)
	for i := 0; i < 50; i++ {
		if got := Analyze(spec, exchanges); !reflect.DeepEqual(first, got) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, first, got)
		}
	}
	specAfter, _ := json.Marshal(spec)
	exAfter, _ := json.Marshal(exchanges)
	if string(specBefore) != string(specAfter) {
		t.Fatal("Analyze mutated its spec input")
	}
	if string(exBefore) != string(exAfter) {
		t.Fatal("Analyze mutated its exchanges input")
	}
	// Mutating a returned Sibling must not poison later runs.
	for i := range first {
		if first[i].Sibling != nil {
			first[i].Sibling.Path = "/mutated"
		}
	}
	for _, op := range Analyze(spec, exchanges) {
		if op.Sibling != nil && op.Sibling.Path == "/mutated" {
			t.Fatal("returned Sibling aliases shared state")
		}
	}
}

func TestHardeningSortOrderExact(t *testing.T) {
	op := func() map[string]any {
		var schema map[string]any
		if err := json.Unmarshal([]byte(hardeningIDsSchema), &schema); err != nil {
			t.Fatalf("schema does not parse: %v", err)
		}
		return map[string]any{
			"requestBody": map[string]any{"content": map[string]any{
				"application/json": map[string]any{"schema": schema}}},
			"responses": map[string]any{"200": map[string]any{"description": "ok"}},
		}
	}
	spec := map[string]any{"paths": map[string]any{
		"/api/zeta/batch":  map[string]any{"post": op()},
		"/api/alpha/batch": map[string]any{"put": op(), "patch": op(), "post": op()},
	}}
	ops := Analyze(spec, nil)
	want := []string{
		"PATCH /api/alpha/batch",
		"POST /api/alpha/batch",
		"PUT /api/alpha/batch",
		"POST /api/zeta/batch",
	}
	if len(ops) != len(want) {
		t.Fatalf("ops = %+v, want %d", ops, len(want))
	}
	for i, w := range want {
		if got := ops[i].Operation.Method + " " + ops[i].Operation.Path; got != w {
			t.Fatalf("ops[%d] = %q, want %q", i, got, w)
		}
	}
}

// TestHardeningBareArrayBodyMaxBatch FAILS today: the
// array-body shape's recorded form is a bare JSON array,
// and batchSize only counts arrays nested under an object
// key, so MaxBatch stays 0 for exactly the operations
// whose shape it is.
func TestHardeningBareArrayBodyMaxBatch(t *testing.T) {
	if got := batchSize(`[1,2,3,4]`); got != 4 {
		t.Errorf("batchSize(bare id scalars) = %d, want 4", got)
	}
	if got := batchSize(`[{"id":1},{"id":2},{"id":3}]`); got != 3 {
		t.Errorf("batchSize(bare id objects) = %d, want 3", got)
	}
	if got := batchSize(`["a","b"]`); got != 2 {
		t.Errorf("batchSize(bare string ids) = %d, want 2", got)
	}
	// End to end: the array-body op in baseSpec, exercised
	// with its declared bare-array body.
	spec := parseSpec(t, baseSpec)
	ops := Analyze(spec, []models.Exchange{
		ex("alice", "PUT", "http://lab/api/orders/bulk-update", 200, `[{"id":1},{"id":2},{"id":3},{"id":4},{"id":5}]`),
	})
	for _, op := range ops {
		if op.Operation.Path == "/api/orders/bulk-update" && op.MaxBatch != 5 {
			t.Errorf("array-body MaxBatch = %d, want 5", op.MaxBatch)
		}
	}
}

func TestHardeningBatchSizeShapes(t *testing.T) {
	cases := map[string]int{
		`{"ids":[1,2,3]}`:                         3,
		`{"document_ids":["a","b"]}`:              2,
		`{"ids":[1,1,1,1]}`:                       4, // duplicates still submitted items
		`{"ids":[-1,-2]}`:                         2,
		`{"outer":{"ids":[1,2,3,4]}}`:             4, // nested ids array
		`{"ids":[1,2],"user_ids":[1,2,3]}`:        3, // largest wins
		`{"items":[{"id":1},{"id":2}]}`:           2, // id objects under any key
		`{"ids":[1,1.5,3]}`:                       0, // one non-ID poisons the array
		`{"ids":[1,null]}`:                        0,
		`{"ids":[1,true]}`:                        0,
		`{"items":[{"id":1},{"name":"x"}]}`:       0, // mixed objects
		`{"items":[{"id":1},2]}`:                  0,
		`{"ids":"not-an-array"}`:                  0,
		`{"ids":[1,2]} trailing`:                  0, // trailing data rejected
		`{"documentIds":[1,2,3]}`:                 3, // wave45: camelCase counts, mirroring secondpath's isIDsKey (was pinned 0)
		`{"a":{"b":{"c":{"ids":[7,8,9,10,11]}}}}`: 5,
	}
	for body, want := range cases {
		if got := batchSize(body); got != want {
			t.Errorf("batchSize(%s) = %d, want %d", body, got, want)
		}
	}
	// A large batch counts in full.
	var b strings.Builder
	b.WriteString(`{"ids":[`)
	for i := 0; i < 10000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d", i)
	}
	b.WriteString(`]}`)
	if got := batchSize(b.String()); got != 10000 {
		t.Fatalf("batchSize(10000 ids) = %d, want 10000", got)
	}
}

// TestHardeningTwoIDsPropertiesDeterministic FAILS today:
// bulkShapeOf returns on the first ids property map
// iteration reaches, so ItemKind flips between runs.
func TestHardeningTwoIDsPropertiesDeterministic(t *testing.T) {
	spec := hardeningBulkSpec(t, "/api/documents/batch", "post",
		`{"type":"object","properties":{
		   "ids":{"type":"array","items":{"type":"integer"}},
		   "user_ids":{"type":"array","items":{"type":"object","properties":{"id":{"type":"integer"}}}}}}`,
		"")
	kinds := map[string]int{}
	for i := 0; i < 200; i++ {
		ops := Analyze(spec, nil)
		if len(ops) != 1 {
			t.Fatalf("ops = %+v, want 1", ops)
		}
		kinds[ops[0].ItemKind]++
	}
	if len(kinds) != 1 {
		t.Fatalf("ItemKind nondeterministic over 200 runs: %v", kinds)
	}
}

// TestHardeningNonJSONMediaDeterministic FAILS today:
// requestBodySchema's non-JSON fallback picks an arbitrary
// map entry, so with two media types the operation is
// bulk on some runs and not others.
func TestHardeningNonJSONMediaDeterministic(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {"/api/documents/batch": {"post": {
	    "requestBody": {"content": {
	      "text/plain": {"schema": {"type": "object", "properties": {"title": {"type": "string"}}}},
	      "application/x-www-form-urlencoded": {"schema": {"type": "array", "items": {"type": "integer"}}}
	    }},
	    "responses": {"200": {"description": "ok"}}}}}
	}`)
	lens := map[int]int{}
	for i := 0; i < 200; i++ {
		lens[len(Analyze(spec, nil))]++
	}
	if len(lens) != 1 {
		t.Fatalf("bulk detection nondeterministic over 200 runs: op counts %v", lens)
	}
}

// TestHardeningIDsPropertyRefResolved FAILS today: the
// ids property's own schema is never $ref-resolved before
// its type is checked, unlike the items schema.
func TestHardeningIDsPropertyRefResolved(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {"/api/documents/batch": {"post": {
	    "requestBody": {"content": {"application/json": {"schema":
	      {"type": "object", "properties": {"document_ids": {"$ref": "#/components/schemas/IdList"}}}}}},
	    "responses": {"200": {"description": "ok"}}}}},
	  "components": {"schemas": {"IdList": {"type": "array", "items": {"type": "integer"}}}}
	}`)
	ops := Analyze(spec, nil)
	if len(ops) != 1 || ops[0].Shape != ShapeIDsProperty || ops[0].ItemKind != ItemIDScalars {
		t.Fatalf("ops = %+v, want one ids-property/id-scalars op via property $ref", ops)
	}
}

func TestHardeningShapeVariants(t *testing.T) {
	// PATCH is a bulk method; DELETE with an ids body is not.
	if ops := Analyze(hardeningBulkSpec(t, "/api/x/batch", "patch", hardeningIDsSchema, ""), nil); len(ops) != 1 {
		t.Fatalf("PATCH bulk ops = %+v, want 1", ops)
	}
	if ops := Analyze(hardeningBulkSpec(t, "/api/x/batch", "delete", hardeningIDsSchema, ""), nil); len(ops) != 0 {
		t.Fatalf("DELETE reported as bulk: %+v", ops)
	}
	// Property-name casing: IDS and Document_IDs match the
	// documented ids/*_ids rule case-insensitively.
	for _, prop := range []string{"IDS", "Ids", "Document_IDs"} {
		schema := fmt.Sprintf(`{"type":"object","properties":{%q:{"type":"array","items":{"type":"string"}}}}`, prop)
		if ops := Analyze(hardeningBulkSpec(t, "/api/x/batch", "post", schema, ""), nil); len(ops) != 1 {
			t.Fatalf("property %q: ops = %+v, want 1", prop, ops)
		}
	}
	// ids property of id-objects.
	ops := Analyze(hardeningBulkSpec(t, "/api/x/batch", "post",
		`{"type":"object","properties":{"ids":{"type":"array","items":{"type":"object","properties":{"id":{"type":"integer"}}}}}}`, ""), nil)
	if len(ops) != 1 || ops[0].ItemKind != ItemIDObjects {
		t.Fatalf("ids of objects: %+v", ops)
	}
	// Items behind a $ref to an id-object schema resolve.
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {"/api/x/batch": {"post": {
	    "requestBody": {"content": {"application/json": {"schema":
	      {"type": "array", "items": {"$ref": "#/components/schemas/Item"}}}}},
	    "responses": {"200": {"description": "ok"}}}}},
	  "components": {"schemas": {"Item": {"type": "object", "properties": {"id": {"type": "integer"}}}}}
	}`)
	if ops := Analyze(spec, nil); len(ops) != 1 || ops[0].ItemKind != ItemIDObjects {
		t.Fatalf("items $ref: %+v", ops)
	}
	// Documented limitation: compositions are not followed.
	ops = Analyze(hardeningBulkSpec(t, "/api/x/batch", "post",
		`{"allOf":[{"type":"object","properties":{"ids":{"type":"array","items":{"type":"integer"}}}}]}`, ""), nil)
	if len(ops) != 0 {
		t.Fatalf("allOf composition reported as bulk: %+v", ops)
	}
}

func TestHardeningRefCycleAndExternal(t *testing.T) {
	// A $ref cycle terminates and is not bulk.
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {"/api/x/batch": {"post": {
	    "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Loop"}}}},
	    "responses": {"200": {"description": "ok"}}}}},
	  "components": {"schemas": {"Loop": {"$ref": "#/components/schemas/Loop"}}}
	}`)
	if ops := Analyze(spec, nil); len(ops) != 0 {
		t.Fatalf("ref cycle reported as bulk: %+v", ops)
	}
	// External refs are not followed (documented:
	// #/components/schemas only).
	spec = hardeningBulkSpec(t, "/api/x/batch", "post",
		`{"$ref":"https://example.test/schemas.json#/Batch"}`, "")
	if ops := Analyze(spec, nil); len(ops) != 0 {
		t.Fatalf("external ref reported as bulk: %+v", ops)
	}
}

func TestHardeningVisibilityStatusBoundaries(t *testing.T) {
	spec := parseSpec(t, baseSpec) // orders op declares no 207
	cases := []struct {
		statuses []int
		want     string
		mixed    bool
	}{
		{[]int{200}, VisibilityUnverifiable, false},
		{[]int{207}, VisibilityVisible, false},
		{[]int{200, 400}, VisibilityVisible, true},
		{[]int{299, 499}, VisibilityVisible, true},
		{[]int{200, 500}, VisibilityUnverifiable, false}, // 5xx is not a per-item refusal
		{[]int{200, 302}, VisibilityUnverifiable, false},
		{[]int{300, 404}, VisibilityUnverifiable, false}, // no 2xx half
		{[]int{404}, VisibilityUnverifiable, false},
		{[]int{0}, VisibilityUnverifiable, false},
		{[]int{199, 403}, VisibilityUnverifiable, false},
	}
	for _, tc := range cases {
		var exchanges []models.Exchange
		for _, status := range tc.statuses {
			exchanges = append(exchanges,
				ex("alice", "PUT", "http://lab/api/orders/bulk-update", status, `{"items":[{"id":1}]}`))
		}
		for _, op := range Analyze(spec, exchanges) {
			if op.Operation.Path != "/api/orders/bulk-update" {
				continue
			}
			if op.Visibility != tc.want || op.MixedStatuses != tc.mixed || op.Hits != len(tc.statuses) {
				t.Errorf("statuses %v: Visibility=%q Mixed=%v Hits=%d, want %q/%v/%d",
					tc.statuses, op.Visibility, op.MixedStatuses, op.Hits, tc.want, tc.mixed, len(tc.statuses))
			}
		}
	}
	// Declared 207 with no traffic stays unexercised, but
	// the declaration is still reported.
	for _, op := range Analyze(spec, nil) {
		if op.Operation.Path == "/api/documents/batch" &&
			(!op.Declared207 || op.Visibility != VisibilityUnexercised) {
			t.Fatalf("declared-207 unexercised op: %+v", op)
		}
	}
}

func TestHardeningHitMatching(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/42", 200, `{"document_ids":[1,2,3,4,5,6,7]}`), // sibling: must not count
		ex("alice", "GET", "http://lab/api/documents/batch", 200, `{"document_ids":[1,2,3]}`),      // wrong method
		ex("alice", "POST", "http://lab/api/undeclared/batch", 200, `{"document_ids":[1,2,3]}`),    // undeclared path
		ex("alice", "post", "http://lab/api/documents/batch?dry=1", 200, `{"document_ids":[1,2]}`), // lowercase method + query
	}
	for _, op := range Analyze(spec, exchanges) {
		if op.Operation.Path == "/api/documents/batch" {
			if op.Hits != 1 || op.MaxBatch != 2 {
				t.Fatalf("Hits=%d MaxBatch=%d, want 1/2 (only the real bulk hit)", op.Hits, op.MaxBatch)
			}
		}
	}
}

func TestHardeningSiblingSelection(t *testing.T) {
	cases := []struct {
		name        string
		bulkPath    string
		siblingPath string
		wantSibling bool
	}{
		{"batch verb", "/api/documents/batch", "/api/documents/{id}", true},
		{"bulk verb", "/api/documents/bulk", "/api/documents/{id}", true},
		{"multi verb", "/api/documents/multi", "/api/documents/{id}", true},
		{"mass verb", "/api/documents/mass", "/api/documents/{id}", true},
		{"bulk-update verb", "/api/documents/bulk-update", "/api/documents/{id}", true},
		{"collection root", "/api/documents", "/api/documents/{id}", true},
		{"prefix boundary", "/api/documents/batch", "/api/documents2/{id}", false},
		{"nested detail", "/api/documents/batch", "/api/documents/{id}/versions/{v}", false},
		{"list is not detail", "/api/documents/batch", "/api/documents", false},
		{"other collection", "/api/documents/batch", "/api/orders/{id}", false},
	}
	for _, tc := range cases {
		spec := hardeningBulkSpec(t, tc.bulkPath, "post", hardeningIDsSchema, tc.siblingPath)
		ops := Analyze(spec, nil)
		if len(ops) != 1 {
			t.Fatalf("%s: ops = %+v, want 1", tc.name, ops)
		}
		if tc.wantSibling && (ops[0].Sibling == nil || ops[0].Sibling.Path != tc.siblingPath) {
			t.Errorf("%s: Sibling = %+v, want %s", tc.name, ops[0].Sibling, tc.siblingPath)
		}
		if !tc.wantSibling && ops[0].Sibling != nil {
			t.Errorf("%s: Sibling = %+v, want nil", tc.name, ops[0].Sibling)
		}
	}
	// Two detail params: the choice is deterministic
	// (operations are path-sorted, {id} before {slug}).
	spec := parseSpec(t, `{
	  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
	  "paths": {
	    "/api/documents/batch": {"post": {
	      "requestBody": {"content": {"application/json": {"schema": `+hardeningIDsSchema+`}}},
	      "responses": {"200": {"description": "ok"}}}},
	    "/api/documents/{slug}": {"get": {"responses": {"200": {"description": "ok"}}}},
	    "/api/documents/{id}": {"get": {"responses": {"200": {"description": "ok"}}}}
	  }
	}`)
	for i := 0; i < 20; i++ {
		ops := Analyze(spec, nil)
		if len(ops) != 1 || ops[0].Sibling == nil || ops[0].Sibling.Path != "/api/documents/{id}" {
			t.Fatalf("run %d: sibling = %+v, want /api/documents/{id}", i, ops)
		}
	}
}

func TestHardeningAuthRankMatrix(t *testing.T) {
	// bulkSecurity / siblingSecurity are raw fragments:
	// "" means the key is absent (global or undeclared).
	build := func(global, bulkSecurity, siblingSecurity string) map[string]any {
		frag := func(s string) string {
			if s == "" {
				return ""
			}
			return `"security": ` + s + `,`
		}
		globalFrag := ""
		if global != "" {
			globalFrag = `"security": ` + global + `,`
		}
		return parseSpec(t, `{
		  "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
		  `+globalFrag+`
		  "paths": {
		    "/api/documents/batch": {"post": {`+frag(bulkSecurity)+`
		      "requestBody": {"content": {"application/json": {"schema": `+hardeningIDsSchema+`}}},
		      "responses": {"200": {"description": "ok"}}}},
		    "/api/documents/{id}": {"get": {`+frag(siblingSecurity)+`
		      "responses": {"200": {"description": "ok"}}}}
		  },
		  "components": {"securitySchemes": {
		    "bearerAuth": {"type": "http", "scheme": "bearer"},
		    "apiKey": {"type": "apiKey", "in": "header", "name": "X-Api-Key"}}}
		}`)
	}
	bearer := `[{"bearerAuth": []}]`
	both := `[{"bearerAuth": [], "apiKey": []}]`
	public := `[]`
	cases := []struct {
		name                  string
		global, bulk, sibling string
		want                  string
	}{
		{"both secured same scheme", "", bearer, bearer, AuthMatches},
		{"bulk covers superset", "", both, bearer, AuthMatches},
		{"bulk missing a scheme", "", bearer, both, AuthWeaker},
		{"global bulk vs secured sibling", bearer, "", bearer, AuthMatches},
		{"global bulk vs public sibling", bearer, "", public, AuthStronger},
		{"public bulk vs global sibling", bearer, public, "", AuthWeaker},
		{"both global", bearer, "", "", AuthMatches},
		{"both undeclared", "", "", "", AuthMatches},
		{"both public", "", public, public, AuthMatches},
		{"undeclared bulk vs public sibling", "", "", public, AuthWeaker},
		{"public bulk vs undeclared sibling", "", public, "", AuthStronger},
		{"secured bulk vs undeclared sibling", "", bearer, "", AuthStronger},
	}
	for _, tc := range cases {
		ops := Analyze(build(tc.global, tc.bulk, tc.sibling), nil)
		if len(ops) != 1 {
			t.Fatalf("%s: ops = %+v, want 1", tc.name, ops)
		}
		if ops[0].AuthVerdict != tc.want {
			t.Errorf("%s: AuthVerdict = %q, want %q", tc.name, ops[0].AuthVerdict, tc.want)
		}
	}
}

func TestHardeningDetailNeverLeaksRecordedValues(t *testing.T) {
	const canary = "canary-bulk-hardening-9e1b"
	spec := parseSpec(t, baseSpec)
	exchanges := []models.Exchange{
		ex("alice", "POST", "http://lab/api/documents/batch?k="+canary, 200,
			`{"document_ids":["`+canary+`"]}`),
		ex("bob", "PUT", "http://lab/api/orders/bulk-update", 207,
			`{"items":[{"id":"`+canary+`"}]}`),
	}
	ops := Analyze(spec, exchanges)
	if len(ops) != 2 {
		t.Fatalf("ops = %+v, want 2", ops)
	}
	for _, op := range ops {
		if strings.Contains(op.Detail(), canary) {
			t.Fatalf("canary leaked into Detail: %q", op.Detail())
		}
		if strings.Contains(fmt.Sprintf("%+v", op), canary) {
			t.Fatalf("canary leaked into BulkOp: %+v", op)
		}
	}
}
