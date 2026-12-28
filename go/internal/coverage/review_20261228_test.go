package coverage

// Review 2026-12-28: an encoded dot segment in an effective
// route prefix (server URL, Swagger basePath, or a server
// variable default) must resolve exactly like its plain
// spelling. Everywhere else in this package a segment that
// decodes to "." or ".." is a dot segment (concrete traffic
// carrying one matches nothing, a path template carrying one
// is not a route), and cleanPathPrefix already resolves the
// plain spellings in a prefix. But the encoded spellings
// survived prefix cleaning, then validRoutePath rejected the
// joined path as a dot-segment template — so the operation
// vanished from the inventory entirely, shrinking the
// coverage denominator instead of being inventoried under
// its normalised prefix.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReview20261228EncodedDotPrefixResolves(t *testing.T) {
	paths := map[string]any{
		"/users": map[string]any{"get": map[string]any{"operationId": "listUsers"}},
	}
	for name, spec := range map[string]map[string]any{
		"server encoded dotdot": {
			"servers": []any{map[string]any{
				"url": "https://lab.test/api/%2e%2e/internal",
			}},
			"paths": paths,
		},
		"server mixed dotdot": {
			"servers": []any{map[string]any{
				"url": "https://lab.test/api/.%2E/internal",
			}},
			"paths": paths,
		},
		"server encoded dot": {
			"servers": []any{map[string]any{
				"url": "https://lab.test/api/%2e/v1",
			}},
			"paths": paths,
		},
		"basePath encoded dotdot": {
			"basePath": "/api/%2e%2e/internal",
			"paths":    paths,
		},
		"variable default encoded dotdot": {
			"servers": []any{map[string]any{
				"url": "https://lab.test/api/{v}/internal",
				"variables": map[string]any{
					"v": map[string]any{"default": "%2e%2e"},
				},
			}},
			"paths": paths,
		},
	} {
		want := "/internal/users"
		if name == "server encoded dot" {
			want = "/api/v1/users"
		}
		ops := SpecOperations(spec)
		if len(ops) != 1 || ops[0].Path != want {
			t.Errorf("%s: ops=%+v, want one operation at %s", name, ops, want)
			continue
		}
		if op := OperationForURL(ops, "GET", "https://lab.test"+want); op == nil {
			t.Errorf("%s: normalised-prefix traffic did not cover %s", name, want)
		}
		if op := OperationForURL(ops, "GET", "https://lab.test/users"); op != nil {
			t.Errorf("%s: bare-path traffic covered %+v, want nil", name, op)
		}
		report := CoverageReport(ops, []models.Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL: "https://lab.test" + want},
		})
		if len(report) != 1 || report[0].Hits != 1 ||
			len(report[0].CoveredBy) != 1 || report[0].CoveredBy[0] != "alice" {
			t.Errorf("%s: report=%+v, want 1 hit by alice", name, report)
		}
	}
}

// Positive controls: plain dot prefixes keep resolving,
// double-encoded dots stay literal segments (decoding
// happens exactly once), an encoded literal prefix still
// matches its decoded traffic, and an ordinary spec's
// accounting is unchanged.
func TestReview20261228PrefixControlsUnchanged(t *testing.T) {
	paths := map[string]any{
		"/users": map[string]any{"get": map[string]any{}},
	}
	// Plain dotdot in a server prefix already resolved.
	ops := SpecOperations(map[string]any{
		"servers": []any{map[string]any{
			"url": "https://lab.test/api/../internal",
		}},
		"paths": paths,
	})
	if len(ops) != 1 || ops[0].Path != "/internal/users" {
		t.Fatalf("plain dotdot ops=%+v, want /internal/users", ops)
	}
	// Double-encoded dotdot is a literal segment, not a dot
	// segment: it stays in the inventory as written and only
	// traffic carrying that literal segment covers it.
	ops = SpecOperations(map[string]any{
		"servers": []any{map[string]any{
			"url": "https://lab.test/api/%252e%252e/internal",
		}},
		"paths": paths,
	})
	if len(ops) != 1 || ops[0].Path != "/api/%252e%252e/internal/users" {
		t.Fatalf("double-encoded ops=%+v, want literal segment kept", ops)
	}
	if op := OperationForURL(ops, "GET",
		"https://lab.test/api/%252e%252e/internal/users"); op == nil {
		t.Error("double-encoded literal traffic did not cover its operation")
	}
	if op := OperationForURL(ops, "GET", "https://lab.test/internal/users"); op != nil {
		t.Errorf("normalised traffic covered double-encoded literal %+v, want nil", op)
	}
	// Encoded literal prefix segment still matches decoded
	// traffic, and a segment merely containing an encoded
	// dot is not a dot segment.
	ops = SpecOperations(map[string]any{
		"servers": []any{map[string]any{
			"url": "https://lab.test/%61pi/v%2e1",
		}},
		"paths": paths,
	})
	if len(ops) != 1 || ops[0].Path != "/%61pi/v%2e1/users" {
		t.Fatalf("encoded literal ops=%+v, want /%%61pi/v%%2e1/users", ops)
	}
	if op := OperationForURL(ops, "GET", "https://lab.test/api/v.1/users"); op == nil {
		t.Error("decoded traffic did not cover encoded-literal prefix")
	}
	// Ordinary sample spec accounting unchanged.
	ops = SpecOperations(map[string]any{
		"servers": []any{map[string]any{"url": "https://lab.test/api"}},
		"paths": map[string]any{
			"/users":      map[string]any{"get": map[string]any{}, "post": map[string]any{}},
			"/users/{id}": map[string]any{"get": map[string]any{}},
		},
	})
	if len(ops) != 3 {
		t.Fatalf("sample ops=%+v, want 3 operations", ops)
	}
	report := CoverageReport(ops, []models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://lab.test/api/users"},
		{IdentityLabel: "bob", Method: "GET",
			URL: "https://lab.test/users"},
	})
	hits := 0
	for _, row := range report {
		hits += row.Hits
	}
	if hits != 1 {
		t.Errorf("sample total hits=%d, want 1 (bare traffic covers nothing)", hits)
	}
}
