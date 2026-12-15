package evidence

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

type sarifTestLog struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Rules   []struct {
					ID string `json:"id"`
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
			} `json:"locations"`
			Properties map[string]any `json:"properties"`
		} `json:"results"`
	} `json:"runs"`
}

func TestPackSARIFStructureAndRedaction(t *testing.T) {
	in, marker := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pack.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	var log sarifTestLog
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatalf("SARIF is not valid JSON: %v", err)
	}
	if log.Schema == "" || !strings.Contains(log.Schema, "sarif-2.1.0") {
		t.Fatalf("$schema = %q, want a SARIF 2.1.0 schema", log.Schema)
	}
	if log.Version != "2.1.0" {
		t.Fatalf("version = %q, want 2.1.0", log.Version)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(log.Runs))
	}
	driver := log.Runs[0].Tool.Driver
	if driver.Name != "b0la-hunt3r" || driver.Version != ToolVersion {
		t.Fatalf("driver = %q %q, want b0la-hunt3r %q", driver.Name, driver.Version, ToolVersion)
	}
	if len(driver.Rules) != 1 {
		t.Fatalf("rules = %d, want 1", len(driver.Rules))
	}
	wantRule := "BOLA-" + pack.Contract.Oracle.Rule
	if driver.Rules[0].ID != wantRule {
		t.Fatalf("rule id = %q, want %q", driver.Rules[0].ID, wantRule)
	}
	results := log.Runs[0].Results
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	res := results[0]
	if res.RuleID != wantRule || res.Level != "error" {
		t.Fatalf("result ruleId/level = %q/%q, want %q/error", res.RuleID, res.Level, wantRule)
	}
	if !strings.Contains(res.Message.Text, pack.Contract.Finding.Title) {
		t.Fatalf("message %q does not carry finding title %q", res.Message.Text, pack.Contract.Finding.Title)
	}
	if len(res.Locations) != 1 {
		t.Fatalf("locations = %d, want 1", len(res.Locations))
	}
	uri := res.Locations[0].PhysicalLocation.ArtifactLocation.URI
	if !strings.Contains(uri, "/api/notes/1") {
		t.Fatalf("location uri = %q, want the accessed exchange URL", uri)
	}
	for key, want := range map[string]string{
		"owner":        "alice",
		"accessedAs":   "bob",
		"markerSha256": pack.Contract.Canary.MarkerSHA256,
		"verdict":      proofcontract.VerdictConfirmed,
	} {
		if got, _ := res.Properties[key].(string); got != want {
			t.Fatalf("properties[%q] = %v, want %q", key, res.Properties[key], want)
		}
	}
	for _, secret := range []string{marker, "bob-token", "alice-token", "Bearer"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("secret %q leaked into SARIF", secret)
		}
	}
}

func TestPackSARIFRefusesUnconfirmedOrIncomplete(t *testing.T) {
	if _, err := (Pack{}).SARIF(); err == nil {
		t.Fatal("empty pack must not produce SARIF")
	}
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	unconfirmed := pack
	unconfirmed.Contract.Oracle.Verdict = proofcontract.VerdictInconclusive
	if _, err := unconfirmed.SARIF(); err == nil {
		t.Fatal("unconfirmed verdict must not produce SARIF")
	}
	noAccessed := pack
	noAccessed.Contract.Exchanges = nil
	if _, err := noAccessed.SARIF(); err == nil {
		t.Fatal("pack without an accessed exchange must not produce SARIF")
	}
}
