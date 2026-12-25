package negtest

import (
	"strings"
	"testing"
)

// Wave3 lane P 2026-12-25: a raw canary marker in any
// descriptor field was embedded in the generated
// artefacts, and a disguised non-confirming rule
// generated a suite for a downgraded finding.

func TestWave3LanePCanaryMarkerDescriptorRefused(t *testing.T) {
	hex := "0123456789abcdef0123456789abcdef"
	marker := "b0la-canary-" + hex
	base := Finding{Method: "GET", URLTemplate: "/api/notes/{id}",
		ObjectID: "1", Owner: "alice", Attacker: "bob"}
	variants := map[string]func(*Finding){
		"body": func(f *Finding) { f.Method = "PUT"; f.RequestBody = `{"note":"` + marker + `"}` },
		"body disguised": func(f *Finding) {
			f.Method = "PUT"
			f.RequestBody = `{"note":"b0la_canary_` + hex + `"}`
		},
		"object id": func(f *Finding) { f.ObjectID = marker },
		"owner":     func(f *Finding) { f.Owner = marker },
		"template":  func(f *Finding) { f.URLTemplate = "/api/" + marker + "/{id}" },
		"id":        func(f *Finding) { f.ID = marker },
	}
	for name, mut := range variants {
		f := base
		mut(&f)
		suite, err := Generate([]Finding{f}, Options{})
		if err == nil {
			t.Errorf("%s: marker descriptor generated a suite", name)
			continue
		}
		if strings.Contains(err.Error(), hex) {
			t.Errorf("%s: refusal echoed the marker: %v", name, err)
		}
		if strings.Contains(suite.GoTest+suite.ShellScript+suite.Manifest, hex) {
			t.Errorf("%s: artefact leaked the marker", name)
		}
		if _, err := GenerateWorkflow([]Finding{f}, WorkflowOptions{}); err == nil {
			t.Errorf("%s: marker descriptor generated a workflow", name)
		}
	}
}

func TestWave3LanePDisguisedNonConfirmingRuleRefused(t *testing.T) {
	base := Finding{Method: "GET", URLTemplate: "/api/notes/{id}",
		ObjectID: "1", Owner: "alice", Attacker: "bob",
		Verdict: "CONFIRMED"}
	for _, rule := range []string{
		"shared/baseline", "shared:baseline", "shared\u200bbaseline",
		"shared\u00a0baseline", "ｓｈａｒｅｄ_baseline",
	} {
		f := base
		f.Rule = rule
		if _, err := Generate([]Finding{f}, Options{}); err == nil {
			t.Errorf("rule %q generated a suite", rule)
		}
	}
	f := base
	f.Rule = "canary_marker_match"
	if _, err := Generate([]Finding{f}, Options{}); err != nil {
		t.Errorf("confirming rule refused: %v", err)
	}
}
