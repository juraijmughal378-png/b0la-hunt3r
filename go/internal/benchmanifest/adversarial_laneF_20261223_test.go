package benchmanifest

// Adversarial review lane F (2026-12-23): case-ID
// charset alignment with the verdict importer, BOM
// handling, JSON error echo, and seal tampering of
// every manifest/case field.

import (
	"errors"
	"strings"
	"testing"
)

// IDs outside [A-Za-z0-9._-] (starting alphanumeric)
// used to validate and seal, then fail ground-truth
// derivation and verdict import after sealing.
func TestValidateCaseIDCharsetLaneF(t *testing.T) {
	for _, id := range []string{
		"crAPI/read-1", "-leading", ".leading", "_leading",
		"case:1", "case@1", "café-1", "case+1", "case~1",
		"ｃ１", strings.Repeat("c", 129),
	} {
		m := sample()
		m.Cases[0].ID = id
		if probs := m.Validate(); len(probs) == 0 {
			t.Errorf("case id %q validated clean", id)
		}
	}
	for _, id := range []string{"c1", "sample-read-1", "a.b_c-2", "9lives"} {
		m := sample()
		m.Cases[0].ID = id
		if probs := m.Validate(); len(probs) != 0 {
			t.Errorf("case id %q refused: %v", id, probs)
		}
	}
	// Verdict-file keys use the same charset.
	if _, err := ParseVerdicts([]byte(`{"crAPI/read-1":"Bypassed!"}`)); err == nil {
		t.Error("ParseVerdicts accepted slash case ID")
	}
}

// A UTF-8 BOM from a Windows editor is not content,
// matching autorizeimport; a double BOM still refuses.
func TestParseBOMLaneF(t *testing.T) {
	raw := []byte("\ufeff{\"version\":\"1\",\"protocol_hash\":\"" +
		strings.Repeat("a", 64) +
		"\",\"sealed_at\":\"2026-12-18T00:00:00Z\",\"cases\":[]}")
	if _, err := Parse(raw); err != nil {
		t.Errorf("BOM manifest: %v", err)
	}
	if _, err := Parse([]byte("\ufeff\ufeff{}")); err == nil {
		t.Error("double-BOM manifest accepted")
	}
	verdicts, err := ParseVerdicts([]byte("\ufeff{\"c1\":\"Bypassed!\"}"))
	if err != nil || verdicts["c1"] != "Bypassed!" {
		t.Errorf("BOM verdicts: %v %v", verdicts, err)
	}
}

// JSON syntax/type errors must not echo input content:
// the decoder's messages carry the offending character
// and field names.
func TestJSONErrorsDoNotEchoLaneF(t *testing.T) {
	if _, err := Parse([]byte(`{"version": @}`)); err == nil ||
		strings.Contains(err.Error(), "@") {
		t.Errorf("manifest syntax error echoes input: %v", err)
	}
	if _, err := ParseVerdicts([]byte(`{"c1": @}`)); err == nil ||
		strings.Contains(err.Error(), "@") {
		t.Errorf("verdicts syntax error echoes input: %v", err)
	}
	if _, err := Parse([]byte(
		`{"version":1,"cases":[{"id":"c1","vulnerable":"yes"}]}`)); err == nil ||
		strings.Contains(err.Error(), "vulnerable") {
		t.Errorf("manifest type error echoes field: %v", err)
	}
}

// Every manifest and case field is seal-covered:
// tampering any one breaks VerifySeal (as a mismatch,
// or as an invalid-manifest refusal where the edit
// also breaks validation).
func TestVerifySealTamperEveryFieldLaneF(t *testing.T) {
	seal := sample().SealHash()
	tampers := map[string]func(*Manifest){
		"version":       func(m *Manifest) { m.Version = "2" },
		"protocol":      func(m *Manifest) { m.Protocol = "other.md" },
		"protocol hash": func(m *Manifest) { m.ProtocolHash = strings.Repeat("b", 64) },
		"lab versions":  func(m *Manifest) { m.LabVersions = "juice-2" },
		"tool versions": func(m *Manifest) { m.ToolVersions = "autorize-2" },
		"sealed at":     func(m *Manifest) { m.SealedAt = "2026-12-19T10:00:00+05:00" },
		"case id":       func(m *Manifest) { m.Cases[0].ID = "c9" },
		"lab":           func(m *Manifest) { m.Cases[0].Lab = "dvga" },
		"method":        func(m *Manifest) { m.Cases[0].Method = "POST" },
		"endpoint":      func(m *Manifest) { m.Cases[0].EndpointTemplate = "/other/{id}" },
		"object":        func(m *Manifest) { m.Cases[0].ObjectRef = "other-object" },
		"owner":         func(m *Manifest) { m.Cases[0].Owner = "carol" },
		"attacker":      func(m *Manifest) { m.Cases[0].Attacker = "carol" },
		"access type":   func(m *Manifest) { m.Cases[0].AccessType = "write" },
		"label":         func(m *Manifest) { m.Cases[0].Vulnerable = boolp(false) },
		"note":          func(m *Manifest) { m.Cases[0].Note = "edited" },
		"add case": func(m *Manifest) {
			extra := m.Cases[0]
			extra.ID = "c9"
			extra.ObjectRef = "extra-object"
			m.Cases = append(m.Cases, extra)
		},
		"drop case": func(m *Manifest) { m.Cases = m.Cases[:2] },
	}
	for name, tamper := range tampers {
		m := sample()
		tamper(&m)
		err := m.VerifySeal(seal)
		if err == nil {
			t.Errorf("tamper %s: seal verified", name)
			continue
		}
		if len(m.Validate()) == 0 && !errors.Is(err, ErrSealMismatch) {
			t.Errorf("tamper %s: err = %v, want ErrSealMismatch", name, err)
		}
	}
}
