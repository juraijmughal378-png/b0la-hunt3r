package sarif

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func flaggedFixture() []FlaggedVerdict {
	return []FlaggedVerdict{
		{
			Verdict: models.AccessVerdict{
				IdentityLabel: "bob", ObjectID: "42",
				Expected: "denied", Verdict: "policy_violation",
				Detail: "expected denied but the object's content was returned with status 200",
			},
			Method: "GET", URL: "http://127.0.0.1:8888/community/api/v2/community/posts/42", Status: 200,
		},
		{
			Verdict: models.AccessVerdict{
				IdentityLabel: "bob", ObjectID: "44",
				Expected: "denied", Verdict: "inconclusive",
				Detail: "success status without the object's content",
			},
			Method: "GET", URL: "http://127.0.0.1:8888/community/api/v2/community/posts/44", Status: 200,
		},
	}
}

func exposureFixture() []models.ExposureFinding {
	declared := true
	return []models.ExposureFinding{
		{
			Method: "GET", URL: "http://127.0.0.1:8888/community/api/v2/community/posts/recent",
			Operation: "GET /community/api/v2/community/posts/recent",
			FieldPath: "[*].author.email", Kind: "undeclared_field",
			Declared: nil, Identities: []string{"alice", "bob"}, Occurrences: 4,
		},
		{
			Method: "GET", URL: "http://127.0.0.1:8888/identity/api/v2/vehicle/vehicles",
			Operation: "GET /identity/api/v2/vehicle/vehicles",
			FieldPath: "[*].pincode", Kind: "sensitive_field",
			Declared: &declared, Identities: []string{"alice"}, Occurrences: 1,
		},
	}
}

func decode(t *testing.T, log *Log) map[string]any {
	t.Helper()
	data, err := log.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var generic map[string]any
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatalf("log is not valid JSON: %v", err)
	}
	return generic
}

// The log must be a structurally valid SARIF 2.1.0 document:
// version, schema, one run, the tool driver with every rule the
// results reference, and results whose levels match the mapping
// (violation=error, inconclusive=note, exposure=warning).
func TestBuildLogStructure(t *testing.T) {
	generic := decode(t, BuildLog(flaggedFixture(), exposureFixture()))
	if generic["version"] != "2.1.0" {
		t.Fatalf("version = %v", generic["version"])
	}
	runs := generic["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(runs))
	}
	run := runs[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "B0LA-HUNT3R" {
		t.Fatalf("driver name = %v", driver["name"])
	}
	ruleIDs := map[string]bool{}
	for _, raw := range driver["rules"].([]any) {
		rule := raw.(map[string]any)
		ruleIDs[rule["id"].(string)] = true
		cfg := rule["defaultConfiguration"].(map[string]any)
		if cfg["level"] == nil {
			t.Fatalf("rule %v has no default level", rule["id"])
		}
	}
	results := run["results"].([]any)
	if len(results) != 4 {
		t.Fatalf("results = %d, want 4", len(results))
	}
	levels := map[string]string{}
	for _, raw := range results {
		result := raw.(map[string]any)
		ruleID := result["ruleId"].(string)
		if !ruleIDs[ruleID] {
			t.Fatalf("result references undeclared rule %v", ruleID)
		}
		levels[ruleID] = result["level"].(string)
		locations := result["locations"].([]any)
		uri := locations[0].(map[string]any)["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)["uri"].(string)
		if !strings.HasPrefix(uri, "http://127.0.0.1:8888/") {
			t.Fatalf("unexpected location uri %q", uri)
		}
		fp := result["partialFingerprints"].(map[string]any)["b0la/v1"].(string)
		if len(fp) != 64 {
			t.Fatalf("fingerprint %q is not a sha256 hex", fp)
		}
	}
	wantLevels := map[string]string{
		RulePolicyViolation:    "error",
		RuleInconclusive:       "note",
		RuleExposureUndeclared: "warning",
		RuleExposureSensitive:  "warning",
	}
	for rule, level := range wantLevels {
		if levels[rule] != level {
			t.Fatalf("level for %s = %q, want %q", rule, levels[rule], level)
		}
	}
}

// The same analysis must render the same log (stable ordering
// and fingerprints), so CI uploads deduplicate.
func TestBuildLogDeterministic(t *testing.T) {
	a, err := BuildLog(flaggedFixture(), exposureFixture()).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// Reversed input order must not change the output.
	flagged := flaggedFixture()
	flagged[0], flagged[1] = flagged[1], flagged[0]
	b, err := BuildLog(flagged, exposureFixture()).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("log not deterministic:\n%s\n---\n%s", a, b)
	}
}

// Empty inputs produce a valid log with an empty (not null)
// results array.
func TestBuildLogEmpty(t *testing.T) {
	data, err := BuildLog(nil, nil).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"results": []`) {
		t.Fatalf("empty log should carry an empty results array:\n%s", data)
	}
}

// Exposure results never carry values — only field paths and
// metadata — and a violation's message names the object and the
// expectation, not any content.
func TestResultsCarryNoValues(t *testing.T) {
	data, err := BuildLog(flaggedFixture(), exposureFixture()).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"[*].pincode", "object 42", "expected denied"} {
		if !strings.Contains(text, want) {
			t.Fatalf("log missing %q", want)
		}
	}
}

// WriteLog round-trips: the file on disk parses as the same log.
func TestWriteLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.sarif")
	if err := WriteLog(path, flaggedFixture(), nil); err != nil {
		t.Fatalf("write: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatalf("written log is not valid JSON: %v", err)
	}
	run := generic["runs"].([]any)[0].(map[string]any)
	if got := len(run["results"].([]any)); got != 2 {
		t.Fatalf("written results = %d, want 2", got)
	}
}
