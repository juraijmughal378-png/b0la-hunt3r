package benchmanifest

import (
	"fmt"
	"strings"
	"testing"
)

// Lane N continuation 2026-12-31 (wave 4 overall).
//
// Secret labels: Validate refused secret-shaped
// lab/owner/attacker/object_ref, but a token pasted
// into note, endpoint_template, method or a
// manifest-level field sealed clean into the JSON
// and its seal. Labels are never secrets, anywhere.
func TestLaneN2ValidateSecretOtherFields20261231(t *testing.T) {
	secret := "ghp_" + "plantedsecretvalue"
	for name, mutate := range map[string]func(*Manifest){
		"note":     func(m *Manifest) { m.Cases[0].Note = secret },
		"endpoint": func(m *Manifest) { m.Cases[0].EndpointTemplate = "/api/" + secret + "/{id}" },
		"method":   func(m *Manifest) { m.Cases[0].Method = secret },
		"protocol": func(m *Manifest) { m.Protocol = secret },
		"lab versions": func(m *Manifest) {
			m.LabVersions = secret
		},
		"tool versions": func(m *Manifest) {
			m.ToolVersions = secret
		},
		"version": func(m *Manifest) { m.Version = secret },
	} {
		m := sample()
		mutate(&m)
		probs := strings.Join(m.Validate(), "\n")
		if !strings.Contains(probs, "secret") {
			t.Errorf("%s: secret field sealed clean: %q", name, probs)
		}
		if strings.Contains(probs, secret) {
			t.Errorf("%s: secret echoed in problems: %q", name, probs)
		}
	}
	if probs := sample().Validate(); len(probs) != 0 {
		t.Errorf("control manifest refused: %v", probs)
	}
}

// Overflow: Coverage counted an unvalidated manifest
// past the case cap Validate enforces, so a
// hand-built 10001-case manifest reported a corpus
// no sealed manifest can hold.
func TestLaneN2CoverageCaseCap20261231(t *testing.T) {
	m := Manifest{}
	for i := 0; i <= maxCases; i++ {
		m.Cases = append(m.Cases, Case{
			ID: fmt.Sprintf("case-%d", i), Lab: "crapi",
			AccessType: "read", Vulnerable: boolp(i%2 == 0)})
	}
	if out := m.Coverage(); !strings.HasPrefix(out, "10000 case(s)") {
		t.Errorf("coverage past cap: %.60q", out)
	}
	// Control: a small manifest counts exactly.
	if out := sample().Coverage(); !strings.HasPrefix(out, "3 case(s)") {
		t.Errorf("control coverage changed: %q", out)
	}
}

// Duplicate units: the unit key compared the endpoint
// template verbatim (trimmed only), so the same unit
// spelled with a trailing slash or doubled slashes
// sealed as a second case, double-counting one
// displayed unit in every score.
func TestLaneN2DuplicateUnitEndpointSpellings20261231(t *testing.T) {
	for _, endpoint := range []string{
		"/vehicles/{id}/", "//vehicles//{id}", "/vehicles//{id}/",
	} {
		m := sample()
		dup := m.Cases[0]
		dup.ID = "c9"
		dup.EndpointTemplate = endpoint
		m.Cases = append(m.Cases, dup)
		probs := strings.Join(m.Validate(), "\n")
		if !strings.Contains(probs, "same unit of analysis") {
			t.Errorf("endpoint %q: duplicate unit sealed clean: %q",
				endpoint, probs)
		}
	}
	// Control: a genuinely different endpoint is a
	// different unit.
	m := sample()
	other := m.Cases[0]
	other.ID = "c9"
	other.EndpointTemplate = "/vehicles/{id}/location"
	m.Cases = append(m.Cases, other)
	if probs := m.Validate(); len(probs) != 0 {
		t.Errorf("control distinct endpoint refused: %v", probs)
	}
}

// Wave 2 secret labels: strongSecretLabel missed
// ya29./npm_/hf_/xoxs-/JWT shapes, so they sealed
// as case IDs / arm names and printed in Coverage.
func TestLaneN2SecretShapesWave2_20261231(t *testing.T) {
	for _, secret := range []string{
		"ya29." + "plantedsecretvalue",
		"npm_" + "plantedsecretvalue",
		"hf_" + "plantedsecretvalue",
		"xoxs-" + "plantedsecretvalue",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.plantedsecret",
	} {
		m := sample()
		m.Cases[0].ID = secret
		if probs := strings.Join(m.Validate(), "\n"); !strings.Contains(probs, "secret") {
			t.Errorf("secret case ID %q sealed clean: %q", secret, probs)
		}
		if _, _, err := sample().ScoreAll(map[string]map[string]string{
			secret: {"c1": "positive"},
		}); err == nil {
			t.Errorf("secret arm %q scored", secret)
		}
		cov := Manifest{Cases: []Case{{ID: "c1", Lab: secret,
			AccessType: "read", Vulnerable: boolp(true)}}}.Coverage()
		if strings.Contains(cov, "plantedsecret") {
			t.Errorf("secret lab %q in coverage: %q", secret, cov)
		}
	}
	// Control: token-replay arm/ID stays legal.
	if _, order, err := sample().ScoreAll(map[string]map[string]string{
		"token-replay": {"c1": "positive"},
	}); err != nil || len(order) != 1 {
		t.Errorf("control arm refused: %v %v", order, err)
	}
}

// Wave 2 duplicate units: a percent-encoded endpoint
// spelling names the same unit as the plain one.
func TestLaneN2DuplicateUnitPercentEncoded20261231(t *testing.T) {
	m := sample()
	dup := m.Cases[0]
	dup.ID = "c9"
	dup.EndpointTemplate = "/veh%69cles/{id}"
	m.Cases = append(m.Cases, dup)
	if probs := strings.Join(m.Validate(), "\n"); !strings.Contains(probs, "same unit of analysis") {
		t.Errorf("percent-encoded duplicate unit sealed clean: %q", probs)
	}
}

// Wave 3 overflow: Score counts were capped alone,
// so TP=6000 beside FP=6000 serialised a score over
// more cases than a manifest can hold.
func TestLaneN2ScoreConfusionSumCap20261231(t *testing.T) {
	half := 0.5
	s := Score{TP: 6000, FP: 6000, Precision: &half}
	if _, err := s.MarshalJSON(); err == nil {
		t.Error("over-cap score confusion sum marshalled")
	}
	if _, err := (Score{TP: 1}).MarshalJSON(); err != nil {
		t.Errorf("control partial score refused: %v", err)
	}
}
