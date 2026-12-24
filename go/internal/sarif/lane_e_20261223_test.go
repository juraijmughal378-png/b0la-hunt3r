package sarif

// Lane E 2026-12-23: SARIF correctness for code-scanning
// ingestion — every result carries a ruleIndex pointing
// at its declared rule, kind "fail" and a
// region.startLine >= 1, and marshal-time normalisation
// repairs a hand-built log whose ruleIndex/kind/region
// are wrong instead of shipping them.

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

type laneELog struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Rules []struct {
					ID string `json:"id"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex *int   `json:"ruleIndex"`
			Kind      string `json:"kind"`
			Locations []struct {
				PhysicalLocation struct {
					Region *struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

func laneECheck(t *testing.T, raw []byte) {
	t.Helper()
	var log laneELog
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) == 0 {
		t.Fatalf("runs/results = %d/%d, want 1 run with results",
			len(log.Runs), len(log.Runs[0].Results))
	}
	rules := log.Runs[0].Tool.Driver.Rules
	for _, res := range log.Runs[0].Results {
		if res.RuleIndex == nil || *res.RuleIndex < 0 || *res.RuleIndex >= len(rules) ||
			rules[*res.RuleIndex].ID != res.RuleID {
			t.Errorf("result %q ruleIndex %v does not point at its rule (rules %v)",
				res.RuleID, res.RuleIndex, rules)
		}
		if res.Kind != "fail" {
			t.Errorf("result %q kind = %q, want fail", res.RuleID, res.Kind)
		}
		if len(res.Locations) == 0 || res.Locations[0].PhysicalLocation.Region == nil ||
			res.Locations[0].PhysicalLocation.Region.StartLine < 1 {
			t.Errorf("result %q has no region.startLine >= 1", res.RuleID)
		}
	}
}

func TestLaneEBuildLogSARIFCorrectness(t *testing.T) {
	declared := true
	log := BuildLog(
		[]FlaggedVerdict{{
			Verdict: models.AccessVerdict{
				Verdict: "policy_violation", IdentityLabel: "bob",
				ObjectID: "1", Expected: "denied", Detail: "content returned",
			},
			Method: "GET", URL: "https://lab.example/api/notes/1", Status: 200,
		}},
		[]models.ExposureFinding{{
			Kind: "sensitive_field", Method: "GET",
			Operation: "GET /api/notes/{id}", FieldPath: "owner.password_hash",
			URL: "https://lab.example/api/notes/1", Declared: &declared,
			Identities: []string{"bob"}, Occurrences: 1,
		}},
	)
	raw, err := log.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	laneECheck(t, raw)
}

func TestLaneENormalizeRepairsRuleIndexKindRegion(t *testing.T) {
	wrong := 7
	log := &Log{Runs: []Run{{
		Tool: Tool{Driver: Driver{Rules: []Rule{
			{ID: "ZZZ_RULE"}, {ID: "AAA_RULE"},
		}}},
		Results: []Result{
			{RuleID: "ZZZ_RULE", RuleIndex: &wrong, Kind: "bogus",
				Level: "error", Message: Text{"first"},
				Locations: []Location{{PhysicalLocation: PhysicalLocation{
					ArtifactLocation: ArtifactLocation{URI: "https://lab.example/a"},
					Region:           &Region{StartLine: 0},
				}}}},
			{RuleID: "AAA_RULE", Level: "warning", Message: Text{"second"}},
		},
	}}}
	raw, err := log.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	laneECheck(t, raw)
}
