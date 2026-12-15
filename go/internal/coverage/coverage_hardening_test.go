package coverage

import (
	"reflect"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests: covered/uncovered counting, path-template
// matching with concrete ids, method mismatch, and empty
// spec / empty recordings behaviour.

func hardeningSpec() map[string]any {
	return map[string]any{
		"openapi": "3.0.1",
		"paths": map[string]any{
			"/api/users/{userId}": map[string]any{
				"get":    map[string]any{"operationId": "getUser"},
				"put":    map[string]any{"operationId": "putUser"},
				"delete": map[string]any{"operationId": "deleteUser"},
			},
			"/api/users/{userId}/orders/{orderId}": map[string]any{
				"get": map[string]any{"operationId": "getUserOrder"},
			},
			"/api/users/all": map[string]any{
				"get": map[string]any{"operationId": "allUsers"},
			},
			"/api/health": map[string]any{
				"get": map[string]any{"operationId": "health"},
			},
		},
	}
}

func hardeningExchange(label, method, url string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, URL: url, Status: 200}
}

// hardeningReport indexes a report by "METHOD path".
func hardeningReport(ops []models.Operation, exchanges []models.Exchange) map[string]models.OperationCoverage {
	out := map[string]models.OperationCoverage{}
	for _, entry := range CoverageReport(ops, exchanges) {
		out[entry.Operation.Method+" "+entry.Operation.Path] = entry
	}
	return out
}

func TestHardeningCoveredUncoveredCounting(t *testing.T) {
	ops := SpecOperations(hardeningSpec())
	if len(ops) != 6 {
		t.Fatalf("spec operations = %d, want 6: %+v", len(ops), ops)
	}
	exchanges := []models.Exchange{
		hardeningExchange("alice", "GET", "http://lab.test/api/users/42"),
		hardeningExchange("bob", "GET", "http://lab.test/api/users/7"),
		// Same identity again: another hit, but no new CoveredBy label.
		hardeningExchange("alice", "GET", "http://lab.test/api/users/42"),
		hardeningExchange("alice", "GET", "http://lab.test/api/health"),
		// Undeclared traffic must not inflate any count.
		hardeningExchange("alice", "GET", "http://lab.test/api/undeclared"),
		hardeningExchange("bob", "POST", "http://lab.test/api/health"),
	}
	report := CoverageReport(ops, exchanges)
	if len(report) != len(ops) {
		t.Fatalf("report rows = %d, want one per operation (%d)", len(report), len(ops))
	}
	covered, totalHits := 0, 0
	for _, entry := range report {
		totalHits += entry.Hits
		if entry.Hits > 0 {
			covered++
			if len(entry.CoveredBy) == 0 {
				t.Fatalf("covered operation %s %s has no CoveredBy", entry.Operation.Method, entry.Operation.Path)
			}
		} else if len(entry.CoveredBy) != 0 {
			t.Fatalf("uncovered operation %s %s lists CoveredBy %v", entry.Operation.Method, entry.Operation.Path, entry.CoveredBy)
		}
	}
	if covered != 2 {
		t.Fatalf("covered operations = %d, want 2", covered)
	}
	if totalHits != 4 {
		t.Fatalf("total hits = %d, want 4 (undeclared and method-mismatch exchanges excluded)", totalHits)
	}
	uncovered := UncoveredOperations(ops, exchanges)
	if len(uncovered) != 4 {
		t.Fatalf("uncovered operations = %d, want 4: %+v", len(uncovered), uncovered)
	}
	if covered+len(uncovered) != len(ops) {
		t.Fatalf("covered (%d) + uncovered (%d) != operations (%d)", covered, len(uncovered), len(ops))
	}
	byKey := hardeningReport(ops, exchanges)
	user := byKey["GET /api/users/{userId}"]
	if user.Hits != 3 {
		t.Fatalf("GET /api/users/{userId} hits = %d, want 3", user.Hits)
	}
	if !reflect.DeepEqual(user.CoveredBy, []string{"alice", "bob"}) {
		t.Fatalf("GET /api/users/{userId} coveredBy = %v, want [alice bob] (deduplicated, sorted)", user.CoveredBy)
	}
	health := byKey["GET /api/health"]
	if health.Hits != 1 || !reflect.DeepEqual(health.CoveredBy, []string{"alice"}) {
		t.Fatalf("GET /api/health = %+v, want 1 hit by [alice]", health)
	}
	// Every uncovered operation is reported exactly once, in spec order.
	wantUncovered := []string{
		"GET /api/users/all",
		"DELETE /api/users/{userId}",
		"PUT /api/users/{userId}",
		"GET /api/users/{userId}/orders/{orderId}",
	}
	gotUncovered := []string{}
	for _, op := range uncovered {
		gotUncovered = append(gotUncovered, op.Method+" "+op.Path)
	}
	if !reflect.DeepEqual(gotUncovered, wantUncovered) {
		t.Fatalf("uncovered = %v, want %v", gotUncovered, wantUncovered)
	}
}

func TestHardeningPathTemplateMatchingWithIDs(t *testing.T) {
	ops := SpecOperations(hardeningSpec())
	cases := []struct {
		method, url, wantID string
	}{
		// Numeric, UUID-shaped, and slug ids all fill a {param} segment.
		{"GET", "http://lab.test/api/users/42", "getUser"},
		{"GET", "http://lab.test/api/users/550e8400-e29b-41d4-a716-446655440000", "getUser"},
		{"GET", "http://lab.test/api/users/alice-smith_01", "getUser"},
		// Two parameters in one template.
		{"GET", "http://lab.test/api/users/42/orders/1001", "getUserOrder"},
		// Query string and fragment are not part of the path.
		{"GET", "http://lab.test/api/users/42?expand=orders", "getUser"},
		{"GET", "http://lab.test/api/users/42#details", "getUser"},
		// A trailing slash does not change the segment list.
		{"GET", "http://lab.test/api/users/42/", "getUser"},
		// The literal route wins over the parameterised one, so
		// "all" is not swallowed as a userId.
		{"GET", "http://lab.test/api/users/all", "allUsers"},
		// Method matching is case-insensitive.
		{"get", "http://lab.test/api/users/42", "getUser"},
		{"GeT", "http://lab.test/api/users/42", "getUser"},
	}
	for _, tc := range cases {
		op := OperationForURL(ops, tc.method, tc.url)
		if op == nil {
			t.Errorf("OperationForURL(%q, %q) = nil, want operationId %q", tc.method, tc.url, tc.wantID)
			continue
		}
		if op.OperationID != tc.wantID {
			t.Errorf("OperationForURL(%q, %q) operationId = %q, want %q", tc.method, tc.url, op.OperationID, tc.wantID)
		}
	}

	noMatch := []struct{ method, url string }{
		// A parameter fills exactly one segment: it neither
		// spans a slash nor disappears.
		{"GET", "http://lab.test/api/users/42/extra"},
		{"GET", "http://lab.test/api/users"},
		{"GET", "http://lab.test/api/users/42/orders"},
		{"GET", "http://lab.test/api/users/42/orders/1001/items"},
		// Literal segments must match exactly, case included.
		{"GET", "http://lab.test/api/Users/42"},
		{"GET", "http://lab.test/API/users/42"},
		{"GET", "http://lab.test/api/user/42"},
	}
	for _, tc := range noMatch {
		if op := OperationForURL(ops, tc.method, tc.url); op != nil {
			t.Errorf("OperationForURL(%q, %q) = %+v, want nil", tc.method, tc.url, *op)
		}
	}
}

func TestHardeningLiteralHitDoesNotCoverParameterised(t *testing.T) {
	ops := SpecOperations(hardeningSpec())
	exchanges := []models.Exchange{
		hardeningExchange("alice", "GET", "http://lab.test/api/users/all"),
	}
	byKey := hardeningReport(ops, exchanges)
	if got := byKey["GET /api/users/all"]; got.Hits != 1 {
		t.Fatalf("GET /api/users/all hits = %d, want 1", got.Hits)
	}
	if got := byKey["GET /api/users/{userId}"]; got.Hits != 0 || len(got.CoveredBy) != 0 {
		t.Fatalf("GET /api/users/{userId} = %+v, want uncovered: the literal hit must not cover it", got)
	}
}

func TestHardeningMethodMismatchNotCovered(t *testing.T) {
	ops := SpecOperations(hardeningSpec())
	// The path exists in the spec, but only GET/PUT/DELETE are
	// declared on it; a POST recording covers none of them.
	if op := OperationForURL(ops, "POST", "http://lab.test/api/users/42"); op != nil {
		t.Fatalf("POST /api/users/42 matched %+v, want nil (no POST operation declared)", *op)
	}
	// HEAD is not implicitly GET, and PATCH is not PUT.
	if op := OperationForURL(ops, "HEAD", "http://lab.test/api/users/42"); op != nil {
		t.Fatalf("HEAD /api/users/42 matched %+v, want nil", *op)
	}
	if op := OperationForURL(ops, "PATCH", "http://lab.test/api/users/42"); op != nil {
		t.Fatalf("PATCH /api/users/42 matched %+v, want nil", *op)
	}

	exchanges := []models.Exchange{
		hardeningExchange("alice", "POST", "http://lab.test/api/users/42"),
		hardeningExchange("alice", "PATCH", "http://lab.test/api/users/42"),
		hardeningExchange("alice", "HEAD", "http://lab.test/api/health"),
	}
	byKey := hardeningReport(ops, exchanges)
	for key, entry := range byKey {
		if entry.Hits != 0 || len(entry.CoveredBy) != 0 {
			t.Fatalf("%s = %+v, want uncovered: method mismatch must not count as coverage", key, entry)
		}
	}
	if got := len(UncoveredOperations(ops, exchanges)); got != len(ops) {
		t.Fatalf("uncovered = %d, want all %d operations", got, len(ops))
	}

	// One method covering a path does not cover the other
	// methods declared on the same path template.
	exchanges = []models.Exchange{
		hardeningExchange("alice", "GET", "http://lab.test/api/users/42"),
	}
	byKey = hardeningReport(ops, exchanges)
	if got := byKey["GET /api/users/{userId}"]; got.Hits != 1 {
		t.Fatalf("GET /api/users/{userId} hits = %d, want 1", got.Hits)
	}
	for _, key := range []string{"PUT /api/users/{userId}", "DELETE /api/users/{userId}"} {
		if got := byKey[key]; got.Hits != 0 || len(got.CoveredBy) != 0 {
			t.Fatalf("%s = %+v, want uncovered: a GET hit must not cover it", key, got)
		}
	}
}

func TestHardeningEmptySpecAndRecordings(t *testing.T) {
	emptySpecs := []map[string]any{
		nil,
		{},
		{"paths": map[string]any{}},
		{"paths": nil},
		{"openapi": "3.0.1", "paths": map[string]any{"/api/empty": map[string]any{}}},
	}
	for i, spec := range emptySpecs {
		ops := SpecOperations(spec)
		if len(ops) != 0 {
			t.Fatalf("empty spec %d: operations = %+v, want none", i, ops)
		}
		if report := CoverageReport(ops, nil); len(report) != 0 {
			t.Fatalf("empty spec %d: report = %+v, want empty", i, report)
		}
		if uncovered := UncoveredOperations(ops, nil); len(uncovered) != 0 {
			t.Fatalf("empty spec %d: uncovered = %+v, want empty", i, uncovered)
		}
		if op := OperationForURL(ops, "GET", "http://lab.test/api/users/42"); op != nil {
			t.Fatalf("empty spec %d: matched %+v, want nil", i, *op)
		}
	}

	// Recordings against an empty spec cover nothing and are
	// not an error.
	recordings := []models.Exchange{
		hardeningExchange("alice", "GET", "http://lab.test/api/users/42"),
	}
	if report := CoverageReport(nil, recordings); len(report) != 0 {
		t.Fatalf("report for no operations = %+v, want empty", report)
	}
	if uncovered := UncoveredOperations(nil, recordings); len(uncovered) != 0 {
		t.Fatalf("uncovered for no operations = %+v, want empty", uncovered)
	}
	if op := OperationForURL(nil, "GET", "http://lab.test/api/users/42"); op != nil {
		t.Fatalf("matched %+v against no operations, want nil", *op)
	}

	// A real spec with no recordings: every operation is
	// present in the report, uncovered, with zero hits.
	ops := SpecOperations(hardeningSpec())
	for _, recordings := range [][]models.Exchange{nil, {}} {
		report := CoverageReport(ops, recordings)
		if len(report) != len(ops) {
			t.Fatalf("report rows = %d, want %d", len(report), len(ops))
		}
		for _, entry := range report {
			if entry.Hits != 0 || len(entry.CoveredBy) != 0 {
				t.Fatalf("%s %s = %+v, want zero hits and no CoveredBy with no recordings",
					entry.Operation.Method, entry.Operation.Path, entry)
			}
		}
		uncovered := UncoveredOperations(ops, recordings)
		if !reflect.DeepEqual(uncovered, ops) {
			t.Fatalf("uncovered with no recordings = %+v, want all operations %+v", uncovered, ops)
		}
	}
}
