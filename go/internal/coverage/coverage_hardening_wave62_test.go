package coverage

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 62 hardening: padding aggregation, encoded/lookalike
// spellings, malformed-input fabrication, determinism under
// reversed input, and secret/huge-input bounds.

func wave62Ops() []models.Operation {
	return SpecOperations(hardeningSpec())
}

func TestWave62IdentityAndMethodPaddingAggregation(t *testing.T) {
	ops := wave62Ops()
	exchanges := []models.Exchange{
		hardeningExchange(" alice ", " get ", "http://lab.test/api/users/42"),
		hardeningExchange("alice", "GET", "http://lab.test/api/users/7"),
		hardeningExchange("\talice\n", "GeT", " http://lab.test/api/users/9 "),
		// Control/ANSI bytes inside a label must not survive into
		// CoveredBy, where a downstream line-oriented report would
		// render them as injected lines / terminal escapes.
		hardeningExchange("bob\r\nFAKE: covered\x1b[31m", "GET", "http://lab.test/api/users/11"),
		// Empty / whitespace-only identities are unknown, not an
		// identity named "": the hit counts, no label is invented.
		hardeningExchange("", "GET", "http://lab.test/api/health"),
		hardeningExchange("   ", "GET", "http://lab.test/api/health"),
		// Case-distinct labels stay distinct identities.
		hardeningExchange("Alice", "GET", "http://lab.test/api/health"),
	}
	byKey := hardeningReport(ops, exchanges)
	user := byKey["GET /api/users/{userId}"]
	if user.Hits != 4 {
		t.Fatalf("GET /api/users/{userId} hits = %d, want 4 (padded method/URL/label aggregate)", user.Hits)
	}
	want := []string{"alice", "bob FAKE: covered [31m"}
	if !reflect.DeepEqual(user.CoveredBy, want) {
		t.Fatalf("coveredBy = %q, want %q (padding aggregated, control bytes neutralised)", user.CoveredBy, want)
	}
	health := byKey["GET /api/health"]
	if health.Hits != 3 {
		t.Fatalf("GET /api/health hits = %d, want 3", health.Hits)
	}
	if !reflect.DeepEqual(health.CoveredBy, []string{"Alice"}) {
		t.Fatalf("health coveredBy = %q, want [Alice] (no empty identity invented)", health.CoveredBy)
	}
	for _, entry := range CoverageReport(ops, exchanges) {
		for _, label := range entry.CoveredBy {
			if label == "" || strings.ContainsAny(label, "\r\n\x1b") {
				t.Fatalf("unsafe CoveredBy label %q on %s %s", label, entry.Operation.Method, entry.Operation.Path)
			}
		}
	}

	// A hand-built operation with a padded/lowercase method still
	// matches, and empty methods never match anything.
	manual := []models.Operation{
		{Method: " get ", Path: "/api/health", OperationID: "health"},
		{Method: "", Path: "/api/empty", OperationID: "empty"},
	}
	if op := OperationForURL(manual, "GET", "http://lab.test/api/health"); op == nil || op.OperationID != "health" {
		t.Fatalf("padded operation method did not match: %+v", op)
	}
	if op := OperationForURL(manual, "", "http://lab.test/api/empty"); op != nil {
		t.Fatalf("empty method matched %+v, want nil", *op)
	}
	if op := OperationForURL(manual, "G ET", "http://lab.test/api/health"); op != nil {
		t.Fatalf("internally padded method matched %+v, want nil", *op)
	}
}

func TestWave62EncodedAndLookalikePaths(t *testing.T) {
	ops := wave62Ops()
	match := []struct{ url, wantID string }{
		// Percent-encoded literal spelling is the same segment.
		{"http://lab.test/api/%75sers/42", "getUser"},
		{"http://lab.test/api/users/%34%32", "getUser"},
		// An encoded slash stays inside its segment, so it can
		// fill a {param} but never create a new segment.
		{"http://lab.test/api/users/a%2Fb", "getUser"},
	}
	for _, tc := range match {
		op := OperationForURL(ops, "GET", tc.url)
		if op == nil || op.OperationID != tc.wantID {
			t.Errorf("OperationForURL(%q) = %+v, want operationId %q", tc.url, op, tc.wantID)
		}
	}

	noMatch := []string{
		// %2F must not fabricate the literal /all route or an
		// extra segment boundary.
		"http://lab.test/api/users%2Fall",
		"http://lab.test/api%2Fusers%2F42",
		// Double encoding decodes once only.
		"http://lab.test/api/%2575sers/42",
		// Unicode lookalike (Cyrillic е) is a different segment.
		"http://lab.test/api/usеrs/42",
		// Dot segments are normalised away by servers; they must
		// not be counted as a parameter value covering the route.
		"http://lab.test/api/users/..",
		"http://lab.test/api/users/%2e%2e",
		"http://lab.test/api/users/.",
		// The path appearing only in query/fragment covers nothing.
		"http://lab.test/?next=/api/users/42",
		"http://lab.test#/api/users/42",
		// Backslash is not a segment separator here.
		`http://lab.test/api\users\42`,
	}
	for _, rawURL := range noMatch {
		if op := OperationForURL(ops, "GET", rawURL); op != nil {
			t.Errorf("OperationForURL(%q) = %+v, want nil", rawURL, *op)
		}
	}

	// Encoded template spellings in the spec itself: an encoded
	// literal and encoded braces still describe the same route.
	encoded := SpecOperations(map[string]any{
		"paths": map[string]any{
			"/api/%75sers/%7BuserId%7D": map[string]any{
				"get": map[string]any{"operationId": "getUser"},
			},
		},
	})
	if op := OperationForURL(encoded, "GET", "http://lab.test/api/users/42"); op == nil || op.OperationID != "getUser" {
		t.Fatalf("encoded template did not match: %+v (ops %+v)", op, encoded)
	}
}

func TestWave62MalformedAndEmptyInputsNoFabricatedRoot(t *testing.T) {
	ops := []models.Operation{
		{Method: "GET", Path: "/", OperationID: "root"},
		{Method: "GET", Path: "/api/health", OperationID: "health"},
	}
	// A malformed or empty URL has no path; it must not fall
	// through to the zero-segment root operation.
	for _, rawURL := range []string{
		"", "   ", "://lab.test/api/health", "http://lab.test/%zz",
		"?next=/api/health", "#/api/health", "mailto:someone@lab.test",
		"http://lab.test/api/health\x7f", "\x00/api/health",
	} {
		if op := OperationForURL(ops, "GET", rawURL); op != nil {
			t.Errorf("OperationForURL(%q) = %+v, want nil", rawURL, *op)
		}
	}
	// Genuine root requests still match the root operation.
	for _, rawURL := range []string{"http://lab.test", "http://lab.test/", "/"} {
		op := OperationForURL(ops, "GET", rawURL)
		if op == nil || op.OperationID != "root" {
			t.Errorf("OperationForURL(%q) = %+v, want root", rawURL, op)
		}
	}
	// An operation with an empty path is not a root operation.
	if op := OperationForURL([]models.Operation{{Method: "GET", Path: "  "}}, "GET", "http://lab.test/"); op != nil {
		t.Fatalf("empty-path operation matched %+v, want nil", *op)
	}

	exchanges := []models.Exchange{
		hardeningExchange("alice", "GET", "://broken"),
		hardeningExchange("alice", "GET", ""),
		hardeningExchange("alice", "GET", "http://lab.test/"),
	}
	report := CoverageReport(ops, exchanges)
	if report[0].Hits != 1 || report[1].Hits != 0 {
		t.Fatalf("report hits = %d/%d, want root 1 (only the real root hit), health 0",
			report[0].Hits, report[1].Hits)
	}
}

func TestWave62DeterminismTiesAndReversedInput(t *testing.T) {
	// Equal-rank templates (same parameter count, same length)
	// must resolve to the same winner regardless of input order;
	// first-in-slice is not a deterministic rule for callers who
	// did not sort.
	a := models.Operation{Method: "GET", Path: "/api/{aa}", OperationID: "aaOp"}
	b := models.Operation{Method: "GET", Path: "/api/{bb}", OperationID: "bbOp"}
	for _, ops := range [][]models.Operation{{a, b}, {b, a}} {
		op := OperationForURL(ops, "GET", "http://lab.test/api/42")
		if op == nil || op.OperationID != "aaOp" {
			t.Fatalf("tie winner for %v = %+v, want aaOp in both orders", ops, op)
		}
	}
	// Duplicate method+path rows differing only by operationId
	// likewise resolve identically when reversed.
	d1 := models.Operation{Method: "GET", Path: "/api/health", OperationID: "aaa"}
	d2 := models.Operation{Method: "GET", Path: "/api/health", OperationID: "zzz"}
	for _, ops := range [][]models.Operation{{d1, d2}, {d2, d1}} {
		op := OperationForURL(ops, "GET", "http://lab.test/api/health")
		if op == nil || op.OperationID != "aaa" {
			t.Fatalf("duplicate winner = %+v, want aaa in both orders", op)
		}
	}

	// Coverage aggregation is order-independent: reversed
	// exchanges give byte-identical reports, and reversed
	// operations give the same per-operation verdicts.
	ops := wave62Ops()
	exchanges := []models.Exchange{
		hardeningExchange("bob", "GET", "http://lab.test/api/users/7"),
		hardeningExchange("alice", "GET", "http://lab.test/api/users/42"),
		hardeningExchange("alice", "GET", "http://lab.test/api/health"),
		hardeningExchange("carol", "PUT", "http://lab.test/api/users/42"),
	}
	reversed := make([]models.Exchange, len(exchanges))
	for i, ex := range exchanges {
		reversed[len(exchanges)-1-i] = ex
	}
	if got, want := CoverageReport(ops, reversed), CoverageReport(ops, exchanges); !reflect.DeepEqual(got, want) {
		t.Fatalf("reversed exchanges changed report:\n got %+v\nwant %+v", got, want)
	}
	revOps := make([]models.Operation, len(ops))
	for i, op := range ops {
		revOps[len(ops)-1-i] = op
	}
	if got, want := hardeningReport(revOps, exchanges), hardeningReport(ops, exchanges); !reflect.DeepEqual(got, want) {
		t.Fatalf("reversed operations changed verdicts:\n got %+v\nwant %+v", got, want)
	}
	// SpecOperations is stable across repeated calls despite Go
	// map iteration order.
	first := SpecOperations(hardeningSpec())
	for i := 0; i < 25; i++ {
		if got := SpecOperations(hardeningSpec()); !reflect.DeepEqual(got, first) {
			t.Fatalf("SpecOperations call %d = %+v, want %+v", i, got, first)
		}
	}
}

func TestWave62SpecSanitizationSecretsAndHugeInputs(t *testing.T) {
	const marker = "SECRET-MARKER-62"
	spec := map[string]any{
		"paths": map[string]any{
			// Padded path key aggregates onto the canonical path.
			"  /api/health  ": map[string]any{
				"get": map[string]any{"operationId": "health"},
			},
			// The canonical spelling of the same route collapses
			// with the padded one into a single operation.
			"/api/health": map[string]any{
				"get": map[string]any{"operationId": "health2"},
			},
			// A path carrying a newline is not a route; it must
			// not reach a report as an injected line.
			"/api/evil\nFAKE: covered": map[string]any{
				"get": map[string]any{"operationId": "evil"},
			},
			// Non-scalar operationId must not be %v-rendered
			// (that would leak its contents into the report).
			"/api/nested": map[string]any{
				"get": map[string]any{"operationId": map[string]any{"k": marker + "\nFAKE"}},
			},
			// Scalar operationId with control bytes / huge length
			// is single-lined and bounded.
			"/api/noisy": map[string]any{
				"get": map[string]any{"operationId": "noisy\r\nFAKE\x1b[31m " + strings.Repeat("x", 100000)},
			},
		},
	}
	ops := SpecOperations(spec)
	byPath := map[string]models.Operation{}
	for _, op := range ops {
		byPath[op.Path] = op
		if strings.ContainsAny(op.Path, "\r\n") || strings.ContainsAny(op.OperationID, "\r\n\x1b") {
			t.Fatalf("control bytes survived in operation %+v", op)
		}
		if len(op.OperationID) > 256 {
			t.Fatalf("operationId length = %d, want bounded at 256", len(op.OperationID))
		}
	}
	if got := byPath["/api/health"].OperationID; got != "health" {
		t.Fatalf("padded/canonical health operationId = %q, want health (one deduped row): %+v", got, ops)
	}
	if len(ops) != 3 {
		t.Fatalf("operations = %+v, want 3 (newline path skipped)", ops)
	}
	if got := byPath["/api/nested"].OperationID; got != "" {
		t.Fatalf("nested operationId = %q, want empty (no %%v leak)", got)
	}
	blob, err := json.Marshal(ops)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), marker) {
		t.Fatalf("spec secret marker leaked into operations: %s", blob)
	}

	// Exchange URLs carry object ids and query secrets; none of
	// that may appear in a coverage report.
	report := CoverageReport(wave62Ops(), []models.Exchange{
		hardeningExchange("alice", "GET", "http://lab.test/api/users/"+marker+"?token="+marker),
		hardeningExchange(strings.Repeat("y", 100000), "GET", "http://lab.test/api/health"),
	})
	blob, err = json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), marker) {
		t.Fatalf("exchange secret marker leaked into report: %s", blob)
	}
	for _, entry := range report {
		for _, label := range entry.CoveredBy {
			if len(label) > 256 {
				t.Fatalf("CoveredBy label length = %d, want bounded at 256", len(label))
			}
		}
	}

	// LoadSpec: malformed content must not echo file contents in
	// the error, and an oversized file is rejected outright
	// rather than read unbounded into memory.
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("paths: [unclosed\nsecret: "+marker+"\n\t- broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(bad); err == nil {
		t.Fatal("malformed spec loaded")
	} else if strings.Contains(err.Error(), marker) {
		t.Fatalf("LoadSpec error leaked file content: %v", err)
	}
	huge := filepath.Join(dir, "huge.json")
	hugeFile, err := os.Create(huge)
	if err != nil {
		t.Fatal(err)
	}
	// Sparse: the size cap must trigger without the test
	// materialising 32 MiB of fixture.
	if err := hugeFile.Truncate((32 << 20) + 1); err != nil {
		t.Fatal(err)
	}
	if err := hugeFile.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(huge); err == nil {
		t.Fatal("oversized spec loaded")
	}

	// Many operations x many exchanges: verdicts stay exact
	// (and, with templates compiled once, this is not quadratic
	// in re-splitting/regex work).
	const n = 2000
	manyOps := make([]models.Operation, n)
	manyExchanges := make([]models.Exchange, n)
	for i := 0; i < n; i++ {
		manyOps[i] = models.Operation{
			Method:      "GET",
			Path:        fmt.Sprintf("/api/things/%d/{id}", i),
			OperationID: fmt.Sprintf("thing%d", i),
		}
		manyExchanges[i] = hardeningExchange("alice", "GET",
			fmt.Sprintf("http://lab.test/api/things/%d/42", i))
	}
	total := 0
	for _, entry := range CoverageReport(manyOps, manyExchanges) {
		total += entry.Hits
		if entry.Hits != 1 || !reflect.DeepEqual(entry.CoveredBy, []string{"alice"}) {
			t.Fatalf("entry %+v, want exactly 1 hit by alice", entry)
		}
	}
	if total != n {
		t.Fatalf("total hits = %d, want %d", total, n)
	}
}
