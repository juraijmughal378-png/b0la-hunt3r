package benchmanifest

import (
	"strings"
	"testing"
)

// Lane N 2026-12-31 wave3.
//
// Duplicate lines + secret labels in Coverage: it is
// callable on an unvalidated manifest, and it counted
// a duplicated case line twice (inflating the corpus
// and its strata) and printed secret-shaped lab /
// access labels verbatim in the one-line report.
func TestLaneNCoverageDuplicatesAndSecrets20261231(t *testing.T) {
	secret := "ghp_plantedsecretvalue"
	m := Manifest{Cases: []Case{
		{ID: "case-1", Lab: secret, AccessType: "read",
			Vulnerable: boolp(true)},
		{ID: "case-1", Lab: secret, AccessType: "read",
			Vulnerable: boolp(true)},
		{ID: "case-2", Lab: "crapi", AccessType: secret,
			Vulnerable: boolp(false)},
	}}
	out := m.Coverage()
	if strings.Contains(out, secret) {
		t.Errorf("secret-shaped label in coverage: %q", out)
	}
	if !strings.HasPrefix(out, "2 case(s), 1 vulnerable / 1 not") {
		t.Errorf("duplicate case line counted twice: %q", out)
	}
	// Positive controls: distinct IDs in one lab count
	// twice, ordinary labels print, and cases with no
	// ID yet (unsealed draft) are not merged together.
	m = Manifest{Cases: []Case{
		{ID: "case-1", Lab: "crapi", AccessType: "read",
			Vulnerable: boolp(true)},
		{ID: "case-2", Lab: "crapi", AccessType: "read",
			Vulnerable: boolp(false)},
		{Lab: "juice-shop", AccessType: "write"},
		{Lab: "juice-shop", AccessType: "write"},
	}}
	out = m.Coverage()
	if !strings.HasPrefix(out, "4 case(s), 1 vulnerable / 1 not, 2 unlabelled") ||
		!strings.Contains(out, "crapi=2") ||
		!strings.Contains(out, "juice-shop=2") ||
		!strings.Contains(out, "read=2") {
		t.Errorf("control coverage changed: %q", out)
	}
}

// Wave 2 secret labels: Validate sealed a manifest
// whose lab/owner/attacker/object_ref was a pasted
// token (object_ref is documented "never a secret"),
// so the secret was baked into the sealed JSON and
// its seal. Validate must refuse secret-shaped
// label fields without echoing them.
func TestLaneNValidateSecretLabelFields20261231(t *testing.T) {
	secret := "ghp_plantedsecretvalue"
	for _, mutate := range []func(*Manifest){
		func(m *Manifest) { m.Cases[0].Lab = secret },
		func(m *Manifest) { m.Cases[0].Owner = secret },
		func(m *Manifest) { m.Cases[0].Attacker = secret },
		func(m *Manifest) { m.Cases[0].ObjectRef = secret },
	} {
		m := sample()
		mutate(&m)
		probs := strings.Join(m.Validate(), "\n")
		if !strings.Contains(probs, "secret") {
			t.Errorf("secret label field sealed clean: %q", probs)
		}
		if strings.Contains(probs, secret) {
			t.Errorf("secret echoed in problems: %q", probs)
		}
	}
	if probs := sample().Validate(); len(probs) != 0 {
		t.Errorf("control manifest refused: %v", probs)
	}
}

// Wave 3 secret labels: a secret-shaped case ID
// sealed clean, and a secret-shaped ScoreAll arm
// name came back in the returned order list for the
// caller to print. Both are labels, never secrets.
func TestLaneNSecretCaseIDAndArm20261231(t *testing.T) {
	secret := "ghp_plantedsecretvalue"
	m := sample()
	m.Cases[0].ID = secret
	if probs := strings.Join(m.Validate(), "\n"); !strings.Contains(probs, "secret") ||
		strings.Contains(probs, secret) {
		t.Errorf("secret case ID validate problems: %q", probs)
	}
	if _, _, err := sample().ScoreAll(map[string]map[string]string{
		secret: {"c1": "positive"},
	}); err == nil {
		t.Error("secret-shaped arm name scored")
	} else if strings.Contains(err.Error(), secret) {
		t.Errorf("secret arm name echoed: %v", err)
	}
	if _, order, err := sample().ScoreAll(map[string]map[string]string{
		"autorize-default": {"c1": "positive"},
	}); err != nil || len(order) != 1 {
		t.Errorf("control arm refused: %v %v", order, err)
	}
}
