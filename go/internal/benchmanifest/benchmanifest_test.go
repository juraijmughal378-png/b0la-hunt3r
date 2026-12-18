package benchmanifest

import (
	"strings"
	"testing"
)

func boolp(b bool) *bool { return &b }

func sample() Manifest {
	return Manifest{
		Version: "1", Protocol: "docs/autorize-benchmark-protocol.md",
		ProtocolHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SealedAt: "2026-12-18T10:00:00+05:00",
		Cases: []Case{
			{ID: "c1", Lab: "crapi", Method: "GET", EndpointTemplate: "/vehicles/{id}",
				ObjectRef: "alice-vehicle", Owner: "alice", Attacker: "bob",
				AccessType: "read", Vulnerable: boolp(true)},
			{ID: "c2", Lab: "juice", Method: "DELETE", EndpointTemplate: "/api/Addresss/{id}",
				ObjectRef: "alice-address", Owner: "alice", Attacker: "bob",
				AccessType: "delete", Vulnerable: boolp(false)},
			{ID: "c3", Lab: "juice", Method: "GET", EndpointTemplate: "/api/Users",
				ObjectRef: "user-list", Owner: "admin", Attacker: "bob",
				AccessType: "function-level", Vulnerable: boolp(true)},
		},
	}
}

func TestValidateAcceptsSealedManifest(t *testing.T) {
	m := sample()
	if probs := m.Validate(); len(probs) != 0 {
		t.Fatalf("problems: %v", probs)
	}
	if !strings.Contains(m.Coverage(), "3 case(s)") {
		t.Fatalf("coverage: %s", m.Coverage())
	}
}

func TestValidateRefusesDishonestShapes(t *testing.T) {
	m := sample()
	m.ProtocolHash = ""
	m.Cases[1].Vulnerable = nil
	m.Cases = append(m.Cases, m.Cases[0]) // dup id + dup unit
	probs := strings.Join(m.Validate(), "\n")
	for _, want := range []string{"protocol_hash", "unlabelled", "duplicate"} {
		if !strings.Contains(probs, want) {
			t.Errorf("missing %q in:\n%s", want, probs)
		}
	}
}

func TestSealHashChangesOnLabelEdit(t *testing.T) {
	m := sample()
	before := m.SealHash()
	m.Cases[0].Vulnerable = boolp(false)
	if m.SealHash() == before {
		t.Fatal("seal hash unchanged after ground-truth edit")
	}
}

func TestScoreExternalAutorizeLabels(t *testing.T) {
	m := sample()
	sc, err := m.ScoreExternal(map[string]string{
		"c1": "Bypassed!", "c2": "Bypassed!", "c3": "Is enforced??",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sc.TP != 1 || sc.FP != 1 || sc.FN != 1 || sc.Indeterminate != 1 {
		t.Fatalf("score: %+v", sc)
	}
	if sc.Precision == nil || *sc.Precision != 0.5 {
		t.Fatalf("precision: %+v", sc.Precision)
	}
	if _, err := m.ScoreExternal(map[string]string{"nope": "Bypassed!"}); err == nil {
		t.Fatal("unknown case accepted")
	}
	if _, err := m.ScoreExternal(map[string]string{"c1": "maybe"}); err == nil {
		t.Fatal("unrecognised label accepted")
	}
	// Missing vulnerable case counts FN, never vanishes.
	sc, err = m.ScoreExternal(map[string]string{"c2": "Is enforced!"})
	if err != nil || sc.Missing != 2 || sc.FN != 2 || sc.TN != 1 {
		t.Fatalf("missing handling: %+v err=%v", sc, err)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	if _, err := Parse([]byte(`{"version":"1","vulnreable":true}`)); err == nil {
		t.Fatal("typo field accepted")
	}
}

func TestScoreAllFairnessArms(t *testing.T) {
	m := sample()
	scores, order, err := m.ScoreAll(map[string]map[string]string{
		"autorize-tuned":   {"c1": "Bypassed!", "c2": "Is enforced!", "c3": "Bypassed!"},
		"autorize-default": {"c1": "Bypassed!", "c2": "Bypassed!", "c3": "Is enforced??"},
		"b0la-oracle":      {"c1": "CONFIRMED", "c2": "NOT_CONFIRMED", "c3": "INCONCLUSIVE"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(order) != 3 || order[0] != "autorize-default" {
		t.Fatalf("order: %v", order)
	}
	if scores["autorize-tuned"].TP != 2 || scores["autorize-tuned"].FP != 0 {
		t.Fatalf("tuned: %+v", scores["autorize-tuned"])
	}
	if scores["b0la-oracle"].Indeterminate != 1 || scores["b0la-oracle"].FN != 1 {
		t.Fatalf("oracle: %+v", scores["b0la-oracle"])
	}
}

func TestSealCoversToolVersionsAndStrata(t *testing.T) {
	m := sample()
	before := m.SealHash()
	m.ToolVersions = "autorize 1.9"
	if m.SealHash() == before {
		t.Fatal("seal hash ignores tool_versions")
	}
	big := sample()
	for i := 0; i < 10; i++ {
		c := big.Cases[0]
		c.ID = "x" + string(rune('a'+i))
		c.EndpointTemplate = "/x/" + c.ID
		big.Cases = append(big.Cases, c)
	}
	probs := strings.Join(big.Validate(), "\n")
	if !strings.Contains(probs, "stratum") {
		t.Fatalf("missing strata not flagged:\n%s", probs)
	}
	if _, err := Parse([]byte(`{"version":"1"} {"version":"2"}`)); err == nil {
		t.Fatal("trailing JSON accepted")
	}
	sc, err := sample().ScoreExternal(map[string]string{
		"c1": "Bypassed!", "c2": "Bypassed!", "c3": "Is enforced??"})
	if err != nil || sc.Flags != 3 || sc.FlagsPerTP == nil || *sc.FlagsPerTP != 3 {
		t.Fatalf("flags: %+v err=%v", sc, err)
	}
}

func TestParseVerdictsStrict(t *testing.T) {
	ok, err := ParseVerdicts([]byte(`{"c1":"Bypassed!","c2":"Is enforced!"}`))
	if err != nil || len(ok) != 2 {
		t.Fatalf("valid verdicts: %v %v", ok, err)
	}
	for name, raw := range map[string]string{
		"duplicate": `{"c1":"Bypassed!","c1":"Is enforced!"}`,
		"trailing":  `{"c1":"Bypassed!"} {"c2":"x"}`,
		"nonstring": `{"c1":true}`,
		"array":     `["c1"]`,
	} {
		if _, err := ParseVerdicts([]byte(raw)); err == nil {
			t.Fatalf("%s verdicts accepted", name)
		}
	}
}
