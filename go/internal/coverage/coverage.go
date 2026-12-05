// Package coverage is OpenAPI-spec-driven coverage (the AuthProbe
// axis) (Go port).
//
// A crawler only ever sees the endpoints the UI happens to touch —
// that crawl-bounded coverage is one of Autorize's holes. An
// OpenAPI specification is the app's own inventory of operations:
// diffing it against what each identity actually recorded turns
// "we tested what we found" into "we know exactly which operations
// no identity, or only one identity, ever exercised" — and the
// single-identity rows are precisely where cross-identity replay
// (Week 3) has ground truth to work with.
//
// This module is the inventory half of that axis, and it is pure:
// it parses a spec (JSON, or YAML) into Operations, matches
// recorded Exchanges onto path templates, and reports per-operation
// coverage by identity. Fetching specs and driving traffic stay
// with the labs and the Recorder; nothing here does network I/O.
//
// Matching rules (deterministic): an exchange matches an operation
// when the method is equal (case-insensitive) and the URL's path
// matches the template segment-for-segment, a `{param}` segment
// accepting any single non-empty segment. When several templates
// match, the winner is the one with the fewest parameters, then
// the longest path — literal routes beat parameterised ones.
//
// Mirrors b0la_hunt3r/coverage.py.
package coverage

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Methods are the HTTP methods a spec operation may use, in the
// order the Python module checks them.
var Methods = []string{"get", "post", "put", "patch", "delete", "head", "options"}

var paramRe = regexp.MustCompile(`^\{[^/{}]+\}$`)

// LoadSpec reads an OpenAPI specification file (JSON or YAML).
//
// It returns an error when the file does not parse to a mapping
// with a `paths` object — the only part of a spec this module
// consumes.
func LoadSpec(path string) (map[string]any, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var spec map[string]any
	if err := json.Unmarshal(text, &spec); err != nil {
		// Not JSON — try YAML (JSON is valid YAML, so the JSON
		// attempt runs first, as in the Python module).
		var yamlSpec map[string]any
		if yamlErr := yaml.Unmarshal(text, &yamlSpec); yamlErr != nil {
			return nil, yamlErr
		}
		spec = yamlSpec
	}
	if spec == nil {
		return nil, fmt.Errorf("%s is not an OpenAPI spec with a paths object.", path)
	}
	if _, ok := spec["paths"].(map[string]any); !ok {
		return nil, fmt.Errorf("%s is not an OpenAPI spec with a paths object.", path)
	}
	return spec, nil
}

// SpecOperations returns every operation declared in a parsed
// spec, sorted by (path, method) so inventories are stable and
// diffable.
func SpecOperations(spec map[string]any) []models.Operation {
	operations := []models.Operation{}
	paths, _ := spec["paths"].(map[string]any)
	for path, item := range paths {
		itemMap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, method := range Methods {
			details, ok := itemMap[method].(map[string]any)
			if !ok {
				continue
			}
			operations = append(operations, models.Operation{
				Method:      strings.ToUpper(method),
				Path:        path,
				OperationID: pythonStr(details["operationId"], ""),
			})
		}
	}
	sort.Slice(operations, func(i, j int) bool {
		if operations[i].Path != operations[j].Path {
			return operations[i].Path < operations[j].Path
		}
		return operations[i].Method < operations[j].Method
	})
	return operations
}

// pythonStr renders a spec value the way Python's str() does for
// the scalar shapes a spec carries (operationId); missing means
// the default.
func pythonStr(value any, def string) string {
	if value == nil {
		// Missing key and explicit null both fall back: Python's
		// str(None) is "None", but an absent operationId is "".
		// The caller passes "" as the default for a missing key;
		// an explicit null is vanishingly rare in specs.
		return def
	}
	switch v := value.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		if v {
			return "True"
		}
		return "False"
	default:
		return fmt.Sprintf("%v", v)
	}
}

func segments(path string) []string {
	out := []string{}
	for _, segment := range strings.Split(path, "/") {
		if segment != "" {
			out = append(out, segment)
		}
	}
	return out
}

// matchRank ranks how well a template matches a concrete path, or
// reports no match. Lower is better: fewer parameters first, then
// longer (more specific) paths.
func matchRank(operation models.Operation, urlPath string) (int, int, bool) {
	template := segments(operation.Path)
	concrete := segments(urlPath)
	if len(template) != len(concrete) {
		return 0, 0, false
	}
	params := 0
	for i, want := range template {
		if paramRe.MatchString(want) {
			params++
		} else if want != concrete[i] {
			return 0, 0, false
		}
	}
	return params, -len(operation.Path), true
}

// OperationForURL returns the spec operation a concrete request
// belongs to, or nil when no template matches — traffic the spec
// does not declare (or a spec that has drifted from the app).
func OperationForURL(operations []models.Operation, method, rawURL string) *models.Operation {
	index, ok := operationIndexForURL(operations, method, rawURL)
	if !ok {
		return nil
	}
	return &operations[index]
}

// operationIndexForURL is OperationForURL returning the operation's
// index in the slice.
func operationIndexForURL(operations []models.Operation, method, rawURL string) (int, bool) {
	parsed, err := url.Parse(rawURL)
	urlPath := ""
	if err == nil {
		urlPath = parsed.Path
	}
	best := -1
	var bestParams, bestLen int
	for i := range operations {
		operation := &operations[i]
		if operation.Method != strings.ToUpper(method) {
			continue
		}
		params, negLen, ok := matchRank(*operation, urlPath)
		if !ok {
			continue
		}
		if best < 0 || params < bestParams || (params == bestParams && negLen < bestLen) {
			best = i
			bestParams, bestLen = params, negLen
		}
	}
	if best < 0 {
		return 0, false
	}
	return best, true
}

// CoverageReport returns per-operation coverage for a set of
// recordings: which identities exercised each operation and how
// many exchanges matched it, in spec (path, method) order.
// Operations nobody hit appear with empty CoveredBy and zero
// hits.
func CoverageReport(operations []models.Operation, exchanges []models.Exchange) []models.OperationCoverage {
	hits := make([]int, len(operations))
	coveredBy := make([]map[string]bool, len(operations))
	for i := range coveredBy {
		coveredBy[i] = make(map[string]bool)
	}
	for _, exchange := range exchanges {
		index, ok := operationIndexForURL(operations, exchange.Method, exchange.URL)
		if !ok {
			continue
		}
		hits[index]++
		coveredBy[index][exchange.IdentityLabel] = true
	}
	report := make([]models.OperationCoverage, 0, len(operations))
	for i, operation := range operations {
		labels := make([]string, 0, len(coveredBy[i]))
		for label := range coveredBy[i] {
			labels = append(labels, label)
		}
		sort.Strings(labels)
		report = append(report, models.OperationCoverage{
			Operation: operation,
			CoveredBy: labels,
			Hits:      hits[i],
		})
	}
	return report
}

// UncoveredOperations returns the operations no recorded exchange
// matched — the coverage gaps a spec-driven run should drive next.
func UncoveredOperations(operations []models.Operation, exchanges []models.Exchange) []models.Operation {
	out := []models.Operation{}
	for _, entry := range CoverageReport(operations, exchanges) {
		if entry.Hits == 0 {
			out = append(out, entry.Operation)
		}
	}
	return out
}
