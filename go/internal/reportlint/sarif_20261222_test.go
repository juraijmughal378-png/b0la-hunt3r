package reportlint

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// sarifShape mirrors just enough of SARIF 2.1.0 to validate
// the exported JSON shape independently of internal/sarif's
// own struct tags.
type sarifShape struct {
	Version string `json:"version"`
	Schema  string `json:"$schema"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Rules   []struct {
					ID                   string `json:"id"`
					DefaultConfiguration struct {
						Level string `json:"level"`
					} `json:"defaultConfiguration"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
				} `json:"physicalLocation"`
				LogicalLocations []struct {
					Name string `json:"name"`
					Kind string `json:"kind"`
				} `json:"logicalLocations"`
			} `json:"locations"`
			Properties map[string]any `json:"properties"`
		} `json:"results"`
	} `json:"runs"`
}

func decodeSARIF(t *testing.T, data []byte) sarifShape {
	t.Helper()
	var shape sarifShape
	if err := json.Unmarshal(data, &shape); err != nil {
		t.Fatalf("export is not valid JSON: %v\n%s", err, data)
	}
	if shape.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", shape.Version)
	}
	if !strings.Contains(shape.Schema, "sarif-2.1.0") {
		t.Errorf("$schema = %q, want the SARIF 2.1.0 schema", shape.Schema)
	}
	if len(shape.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(shape.Runs))
	}
	if shape.Runs[0].Tool.Driver.Name != "B0LA-HUNT3R" {
		t.Errorf("driver name = %q", shape.Runs[0].Tool.Driver.Name)
	}
	return shape
}

func TestSARIFExportShape(t *testing.T) {
	issues := []Issue{
		{Severity: SeverityWarning, Code: CodeMissingTaxonomyFamily,
			FindingID: "F-002", Message: "CONFIRMED finding has no taxonomy family"},
		{Severity: SeverityError, Code: CodeMissingTitle,
			Message: "report title is empty"},
		{Severity: SeverityError, Code: CodeMissingFix,
			FindingID: "F-001", Message: "CONFIRMED finding has no fix recommendation"},
		{Severity: SeverityError, Code: CodeMissingFix,
			FindingID: "F-002", Message: "CONFIRMED finding has no fix recommendation"},
	}
	data, err := MarshalIssuesSARIFJSON(issues)
	if err != nil {
		t.Fatal(err)
	}
	shape := decodeSARIF(t, data)
	run := shape.Runs[0]

	// One declared rule per distinct code, rule id = issue
	// code verbatim, sorted; default level follows the
	// strongest issue carrying the code.
	wantRules := []struct{ id, level string }{
		{CodeMissingFix, "error"},
		{CodeMissingTaxonomyFamily, "warning"},
		{CodeMissingTitle, "error"},
	}
	if len(run.Tool.Driver.Rules) != len(wantRules) {
		t.Fatalf("rules = %+v, want %d", run.Tool.Driver.Rules, len(wantRules))
	}
	for i, want := range wantRules {
		rule := run.Tool.Driver.Rules[i]
		if rule.ID != want.id || rule.DefaultConfiguration.Level != want.level {
			t.Errorf("rule[%d] = %q/%q, want %q/%q",
				i, rule.ID, rule.DefaultConfiguration.Level, want.id, want.level)
		}
	}

	// Results: errors first, then code/finding; level from
	// severity; location carries the finding id, or "report"
	// for the document-level issue.
	wantResults := []struct{ rule, level, location string }{
		{CodeMissingFix, "error", "F-001"},
		{CodeMissingFix, "error", "F-002"},
		{CodeMissingTitle, "error", "report"},
		{CodeMissingTaxonomyFamily, "warning", "F-002"},
	}
	if len(run.Results) != len(wantResults) {
		t.Fatalf("results = %d, want %d\n%s", len(run.Results), len(wantResults), data)
	}
	for i, want := range wantResults {
		got := run.Results[i]
		if got.RuleID != want.rule || got.Level != want.level {
			t.Errorf("result[%d] = %q/%q, want %q/%q",
				i, got.RuleID, got.Level, want.rule, want.level)
		}
		if got.Message.Text == "" {
			t.Errorf("result[%d] has an empty message", i)
		}
		if len(got.Locations) != 1 ||
			got.Locations[0].PhysicalLocation.ArtifactLocation.URI != want.location ||
			len(got.Locations[0].LogicalLocations) != 1 ||
			got.Locations[0].LogicalLocations[0].Name != want.location {
			t.Errorf("result[%d] locations = %+v, want finding id %q",
				i, got.Locations, want.location)
		}
	}
	if got := run.Results[2].Properties["findingId"]; got != "" {
		t.Errorf("document-level findingId property = %v, want empty", got)
	}

	// Deterministic: input order does not change the bytes,
	// and the caller's slice is not mutated.
	shuffled := []Issue{issues[3], issues[1], issues[0], issues[2]}
	again, err := MarshalIssuesSARIFJSON(shuffled)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, again) {
		t.Errorf("export is not order-independent:\n%s\n---\n%s", data, again)
	}
	if shuffled[0].FindingID != "F-002" || issues[0].Code != CodeMissingTaxonomyFamily {
		t.Error("export mutated its input slice")
	}
}

func TestSARIFExportEmptyAndUnknownSeverity(t *testing.T) {
	data, err := Result{}.MarshalSARIFJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"results": []`)) ||
		!bytes.Contains(data, []byte(`"rules": []`)) {
		t.Errorf("empty export must render [] not null:\n%s", data)
	}
	decodeSARIF(t, data)

	// An unrecognised severity is a warning, never a pass;
	// an empty code/message still render a valid result.
	data, err = MarshalIssuesSARIFJSON([]Issue{{Severity: "fatal"}})
	if err != nil {
		t.Fatal(err)
	}
	shape := decodeSARIF(t, data)
	got := shape.Runs[0].Results[0]
	if got.Level != "warning" || got.RuleID != "unknown_issue" ||
		got.Message.Text != "unknown_issue" {
		t.Errorf("unknown-severity result = %+v", got)
	}
}

func TestSARIFExportRedactsHandBuiltSecrets(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("A1", 12)
	data, err := MarshalIssuesSARIFJSON([]Issue{
		{Severity: SeverityError, Code: CodeSecretShaped,
			FindingID: secret, Message: "leaked " + secret},
		{Severity: SeverityError, Code: secret,
			FindingID: "F-009", Message: "[insert " + secret + "]"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(secret)) {
		t.Errorf("secret-shaped value reached the SARIF export:\n%s", data)
	}
	shape := decodeSARIF(t, data)
	for _, result := range shape.Runs[0].Results {
		if result.Message.Text != "[redacted]" {
			t.Errorf("message = %q, want [redacted]", result.Message.Text)
		}
	}
}

func TestSARIFExportFromLint(t *testing.T) {
	doc := Document{Findings: []Finding{{
		ID: "F-100", Verdict: "CONFIRMED", Severity: "high",
		Endpoint: "/api/invoices/{id}",
	}}}
	result := Lint(doc)
	if result.Pass() {
		t.Fatal("fixture document unexpectedly passes lint")
	}
	data, err := result.MarshalSARIFJSON()
	if err != nil {
		t.Fatal(err)
	}
	shape := decodeSARIF(t, data)
	if len(shape.Runs[0].Results) != len(result.Issues) {
		t.Fatalf("results = %d, lint issues = %d",
			len(shape.Runs[0].Results), len(result.Issues))
	}
	seen := map[string]bool{}
	for _, r := range shape.Runs[0].Results {
		seen[r.RuleID] = true
		if r.Level != "error" && r.Level != "warning" {
			t.Errorf("level = %q, want error or warning", r.Level)
		}
	}
	for _, code := range []string{
		CodeMissingTitle, CodeMissingFix, CodeMissingTaxonomyFamily,
	} {
		if !seen[code] {
			t.Errorf("export missing rule id %q (the issue code)", code)
		}
	}
	if log := result.SARIFLog(); log.Version != "2.1.0" ||
		len(log.Runs) != 1 || len(log.Runs[0].Results) != len(result.Issues) {
		t.Errorf("SARIFLog shape = %+v", log)
	}
}
