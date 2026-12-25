package coverage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Adversarial hardening (2026-12-19): spec path matching,
// secret leakage through spec/report surfaces, and counting
// correctness under duplicate or hostile spellings.

func TestHardening20261219SpecMethodKeySpellings(t *testing.T) {
	// A hand-written spec that capitalises or pads its method
	// keys still declares those operations. Silently dropping
	// them is a coverage blind spot: the tool would report
	// nothing uncovered for routes it never inventoried.
	spec := map[string]any{
		"paths": map[string]any{
			"/api/users/{id}": map[string]any{
				"GET":    map[string]any{"operationId": "getUserUpper"},
				" put ":  map[string]any{"operationId": "putUserPadded"},
				"Delete": map[string]any{"operationId": "deleteUserMixed"},
			},
			// The same operation declared under two spellings
			// of the method key is one operation, not two.
			"/api/health": map[string]any{
				"get": map[string]any{"operationId": "health"},
				"GET": map[string]any{"operationId": "healthUpper"},
			},
			// Non-method path-item fields stay ignored.
			"/api/meta": map[string]any{
				"summary":    map[string]any{"operationId": "notAnOperation"},
				"parameters": map[string]any{"operationId": "alsoNot"},
				"get":        map[string]any{"operationId": "meta"},
			},
		},
	}
	ops := SpecOperations(spec)
	got := []string{}
	for _, op := range ops {
		got = append(got, op.Method+" "+op.Path+" "+op.OperationID)
	}
	want := []string{
		"GET /api/health health",
		"GET /api/meta meta",
		"DELETE /api/users/{id} deleteUserMixed",
		"GET /api/users/{id} getUserUpper",
		"PUT /api/users/{id} putUserPadded",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("operations = %q, want %q", got, want)
	}
	// And the inventoried operations actually count coverage.
	report := hardeningReport(ops, []models.Exchange{
		hardeningExchange("alice", "GET", "http://lab.test/api/users/42"),
		hardeningExchange("alice", "PUT", "http://lab.test/api/users/42"),
	})
	if report["GET /api/users/{id}"].Hits != 1 || report["PUT /api/users/{id}"].Hits != 1 {
		t.Fatalf("uppercase/padded-method operations did not count hits: %+v", report)
	}
}

func TestHardening20261219DuplicateRouteSpellingsCollapse(t *testing.T) {
	// The same route spelled several ways in one spec (trailing
	// slash, doubled slash, percent-encoded literal, renamed
	// parameter) is one operation. Keeping every spelling makes
	// coverage land on one row while its twins are falsely
	// reported uncovered forever.
	spec := map[string]any{
		"paths": map[string]any{
			"/api/users/{id}":     map[string]any{"get": map[string]any{"operationId": "getUser"}},
			"/api/users/{userId}": map[string]any{"get": map[string]any{"operationId": "getUserRenamed"}},
			"/api/users/{id}/":    map[string]any{"get": map[string]any{"operationId": "getUserSlash"}},
			"/api//users/{id}":    map[string]any{"get": map[string]any{"operationId": "getUserDoubleSlash"}},
			"/api/%75sers/{id}":   map[string]any{"get": map[string]any{"operationId": "getUserEncoded"}},
			"/api/health":         map[string]any{"get": map[string]any{"operationId": "health"}},
			"/api/health/":        map[string]any{"get": map[string]any{"operationId": "healthSlash"}},
			"/":                   map[string]any{"get": map[string]any{"operationId": "root"}},
			"//":                  map[string]any{"get": map[string]any{"operationId": "rootDoubleSlash"}},
			// A literal segment that merely looks parameter-ish
			// is a different route and must not collapse.
			"/api/users/{id}.json": map[string]any{"get": map[string]any{"operationId": "getUserJSON"}},
		},
	}
	ops := SpecOperations(spec)
	// Deterministic across map iteration order.
	for i := 0; i < 25; i++ {
		if again := SpecOperations(spec); !reflect.DeepEqual(again, ops) {
			t.Fatalf("SpecOperations call %d = %+v, want %+v", i, again, ops)
		}
	}
	got := []string{}
	for _, op := range ops {
		got = append(got, op.Method+" "+op.Path+" "+op.OperationID)
	}
	want := []string{
		"GET / root",
		"GET /api/health health",
		"GET /api/users/{id} getUser",
		"GET /api/users/{id}.json getUserJSON",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("operations = %q, want %q (duplicate spellings collapsed, canonical kept)", got, want)
	}

	exchanges := []models.Exchange{
		hardeningExchange("alice", "GET", "http://lab.test/api/users/42"),
		hardeningExchange("alice", "GET", "http://lab.test/api/health"),
		hardeningExchange("alice", "GET", "http://lab.test/"),
	}
	if uncovered := UncoveredOperations(ops, exchanges); len(uncovered) != 1 ||
		uncovered[0].OperationID != "getUserJSON" {
		t.Fatalf("uncovered = %+v, want only getUserJSON (covered routes have no phantom twins)", uncovered)
	}
}

func TestHardening20261219HostileSpecPathsNotCopied(t *testing.T) {
	const marker = "SECRET-MARKER-20261219"
	spec := map[string]any{
		// Material outside paths is never copied into operations.
		"info":    map[string]any{"description": marker},
		"servers": []any{map[string]any{"url": "http://lab.test/?token=" + marker}},
		"components": map[string]any{
			"securitySchemes": map[string]any{"k": map[string]any{"description": marker}},
		},
		"paths": map[string]any{
			"/api/health": map[string]any{"get": map[string]any{"operationId": "health"}},
			// A path key carrying a query or fragment is not a
			// route; copying it verbatim would leak whatever
			// credential the query carries into every report.
			"/api/users?token=" + marker: map[string]any{"get": map[string]any{"operationId": "queryPath"}},
			"/api/users#" + marker:       map[string]any{"get": map[string]any{"operationId": "fragmentPath"}},
			// Bidi/format controls in a path spoof line-oriented
			// reports (the visual order differs from the bytes).
			"/api/\u202eevil":    map[string]any{"get": map[string]any{"operationId": "bidiPath"}},
			"/api/\ufeffhealth2": map[string]any{"get": map[string]any{"operationId": "bomPath"}},
			"/api/\U000e0041tag": map[string]any{"get": map[string]any{"operationId": "tagPath"}},
			// An unbounded path key must not be copied unbounded
			// into reports.
			"/api/" + strings.Repeat("x", 100000): map[string]any{"get": map[string]any{"operationId": "hugePath"}},
			// Encoded spellings of the same characters are
			// ordinary literal segments and stay usable.
			"/api/users%3Fadmin": map[string]any{"get": map[string]any{"operationId": "encodedQuestion"}},
		},
	}
	ops := SpecOperations(spec)
	blob, err := json.Marshal(ops)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), marker) {
		t.Fatalf("spec secret marker leaked into operations: %s", blob)
	}
	got := []string{}
	for _, op := range ops {
		got = append(got, op.OperationID)
		if len(op.Path) > 8192 {
			t.Fatalf("operation path length = %d, want bounded: %.40q...", len(op.Path), op.Path)
		}
	}
	if want := []string{"health", "encodedQuestion"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("operationIds = %q, want %q (hostile path keys skipped)", got, want)
	}
	if op := OperationForURL(ops, "GET", "http://lab.test/api/users%3Fadmin"); op == nil ||
		op.OperationID != "encodedQuestion" {
		t.Fatalf("encoded literal ? segment did not match: %+v", op)
	}

	// LoadSpec errors stay generic for JSON-shaped garbage too:
	// the parser error must not echo file contents.
	dir := t.TempDir()
	for name, content := range map[string]string{
		"wrongtype.json": `{"paths": "` + marker + `"}`,
		// Trailing garbage and appended second documents are
		// rejected, not silently ignored by the YAML fallback:
		// which spec was loaded must never be ambiguous.
		"trailing.json":  `{"paths": {}} ` + marker,
		"seconddoc.yaml": "{\"paths\": {}}\n---\npaths:\n  /evil:\n    get:\n      operationId: " + marker + "\n",
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSpec(path); err == nil {
			t.Fatalf("%s loaded, want error", name)
		} else if strings.Contains(err.Error(), marker) {
			t.Fatalf("%s error leaked file content: %v", name, err)
		}
	}
}

func TestHardening20261219ExoticSegmentSpellings(t *testing.T) {
	ops := wave62Ops()
	match := []struct{ url, wantID string }{
		// Double-encoded dot segment is a literal value, not a
		// dot segment: decoding happens exactly once.
		{"http://lab.test/api/users/%252e%252e", "getUser"},
		// A semicolon matrix parameter is part of the segment
		// value; it fills a parameter like any other value.
		{"http://lab.test/api/users/42;jsessionid=abc", "getUser"},
		// Relative and scheme-relative recordings still carry
		// a matchable path.
		{"api/users/42", "getUser"},
		{"//lab.test/api/users/42", "getUser"},
	}
	for _, tc := range match {
		op := OperationForURL(ops, "GET", tc.url)
		if op == nil || op.OperationID != tc.wantID {
			t.Errorf("OperationForURL(%q) = %+v, want operationId %q", tc.url, op, tc.wantID)
		}
	}
	noMatch := []string{
		// Mixed encoded/plain dot segments decode to "..".
		"http://lab.test/api/users/%2e.",
		"http://lab.test/api/users/.%2e",
		"http://lab.test/api/users/%2E%2e",
		// Overlong UTF-8 slash and fullwidth slash are not
		// segment separators and must not fabricate /all.
		"http://lab.test/api/users%c0%afall",
		"http://lab.test/api/users\uff0fall",
		// A matrix parameter does not turn a literal route
		// into a match for a different spelling.
		"http://lab.test/api/health;jsessionid=abc",
		// Dot-relative recordings are not resolved against an
		// unknown base; they cover nothing rather than guess.
		"../api/users/42",
		"./api/users/42",
	}
	for _, rawURL := range noMatch {
		if op := OperationForURL(ops, "GET", rawURL); op != nil {
			t.Errorf("OperationForURL(%q) = %+v, want nil", rawURL, *op)
		}
	}

	// '+' is a literal plus in a path segment, not a space:
	// the two spellings are different literal routes.
	plus := []models.Operation{
		{Method: "GET", Path: "/api/a+b", OperationID: "plus"},
		{Method: "GET", Path: "/api/a b", OperationID: "space"},
	}
	if op := OperationForURL(plus, "GET", "http://lab.test/api/a+b"); op == nil || op.OperationID != "plus" {
		t.Fatalf("plus segment matched %+v, want plus", op)
	}
	if op := OperationForURL(plus, "GET", "http://lab.test/api/a%20b"); op == nil || op.OperationID != "space" {
		t.Fatalf("encoded space matched %+v, want space", op)
	}
	// Unicode normalisation forms are distinct segments:
	// composed and decomposed spellings do not silently merge.
	unicodeOps := []models.Operation{
		{Method: "GET", Path: "/api/caf\u00e9", OperationID: "composed"},
	}
	if op := OperationForURL(unicodeOps, "GET", "http://lab.test/api/cafe\u0301"); op != nil {
		t.Fatalf("decomposed spelling matched %+v, want nil (exact segment comparison)", *op)
	}
	// Partial-segment templates are parameters with literal
	// surroundings (lane L, 2026-12-25: {name}.json never
	// matched real traffic, so the operation read as
	// permanently uncovered); empty braces stay literal.
	literal := []models.Operation{
		{Method: "GET", Path: "/files/{name}.json", OperationID: "partial"},
		{Method: "GET", Path: "/files/{}", OperationID: "emptyBraces"},
	}
	if op := OperationForURL(literal, "GET", "http://lab.test/files/report.json"); op == nil ||
		op.OperationID != "partial" {
		t.Fatalf("partial template matched %+v, want partial", op)
	}
	if op := OperationForURL(literal, "GET", "http://lab.test/files/%7Bname%7D.json"); op == nil ||
		op.OperationID != "partial" {
		t.Fatalf("literal partial segment did not match itself: %+v", op)
	}
	if op := OperationForURL(literal, "GET", "http://lab.test/files/anything"); op != nil {
		t.Fatalf("empty braces acted as a parameter: %+v", *op)
	}
}

func TestHardening20261219CountingInvariantsMixedBag(t *testing.T) {
	const marker = "SECRET-MARKER-20261219"
	ops := wave62Ops()
	exchanges := []models.Exchange{
		// Three hits on getUser; two labels after sanitisation
		// (zero-width and bidi format bytes do not mint new
		// identities, case still distinguishes).
		hardeningExchange("alice", "GET", "http://lab.test/api/users/42"),
		hardeningExchange("\u200balice\u202e", "GET", "http://lab.test/api/users/7"),
		hardeningExchange("Alice", "GET", "http://lab.test/api/users/9"),
		// Userinfo, query and fragment secrets ride along in
		// the URL; only the path may influence the report.
		hardeningExchange("bob", "GET", "http://user:"+marker+"@lab.test/api/health?token="+marker+"#"+marker),
		// Everything below must count for nothing.
		hardeningExchange("alice", "GET", "http://lab.test/api/users/%2e%2e"),
		hardeningExchange("alice", "POST", "http://lab.test/api/health"),
		hardeningExchange("alice", "", "http://lab.test/api/health"),
		hardeningExchange("alice", "GET", ""),
		hardeningExchange("alice", "GET", "http://lab.test/api/undeclared"),
	}
	report := CoverageReport(ops, exchanges)
	totalHits, covered := 0, 0
	for _, entry := range report {
		totalHits += entry.Hits
		if entry.Hits > 0 {
			covered++
		}
		// CoveredBy is sorted and duplicate-free.
		for i := 1; i < len(entry.CoveredBy); i++ {
			if entry.CoveredBy[i-1] >= entry.CoveredBy[i] {
				t.Fatalf("CoveredBy not strictly sorted/unique: %q", entry.CoveredBy)
			}
		}
	}
	if totalHits != 4 {
		t.Fatalf("total hits = %d, want 4 (only real matches count)", totalHits)
	}
	uncovered := UncoveredOperations(ops, exchanges)
	if covered+len(uncovered) != len(ops) {
		t.Fatalf("covered %d + uncovered %d != operations %d", covered, len(uncovered), len(ops))
	}
	byKey := hardeningReport(ops, exchanges)
	user := byKey["GET /api/users/{userId}"]
	if user.Hits != 3 || !reflect.DeepEqual(user.CoveredBy, []string{"Alice", "alice"}) {
		t.Fatalf("getUser = %+v, want 3 hits by [Alice alice]", user)
	}
	blob, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), marker) {
		t.Fatalf("exchange secret marker leaked into report: %s", blob)
	}
}

func TestHardening20261219OperationForURLReturnsCopy(t *testing.T) {
	// The returned operation must not alias the caller's slice:
	// a caller mutating the result (or a later append reusing
	// the backing array) must not rewrite the inventory other
	// code is matching against.
	ops := wave62Ops()
	op := OperationForURL(ops, "GET", "http://lab.test/api/health")
	if op == nil {
		t.Fatal("health did not match")
	}
	op.Path = "/api/pwned"
	op.OperationID = "pwned"
	for _, entry := range ops {
		if entry.Path == "/api/pwned" || entry.OperationID == "pwned" {
			t.Fatalf("mutating the returned operation rewrote the input slice: %+v", ops)
		}
	}
	again := OperationForURL(ops, "GET", "http://lab.test/api/health")
	if again == nil || again.OperationID != "health" || again.Path != "/api/health" {
		t.Fatalf("second lookup = %+v, want the original health operation", again)
	}
}
