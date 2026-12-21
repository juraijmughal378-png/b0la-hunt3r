package benchmanifest

// Wave20 hardening (2026-12-20): trailing-bracket
// acceptance (dec.More() is false before a stray
// '}'/']'), long-s duplicate keys, invalid UTF-8 /
// lone-surrogate collapse, format-character lookalike
// identities, coverage-format forging, arm-name folds,
// multi-word methods, and oversized-manifest walks.

import (
	"fmt"
	"strings"
	"testing"
)

func TestWave20ParseRejectsTrailingBracketAndNonObject(t *testing.T) {
	for _, raw := range []string{
		`{"version":"1","cases":[]} }`,
		`{"version":"1","cases":[]} ]`,
		`{"version":"1","cases":[]} garbage`,
		`null`, `[]`, `"manifest"`, ``, `   `,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("Parse(%q) accepted", raw)
		}
	}
	for _, raw := range []string{
		`{"c1":"Bypassed!"} }`, `{"c1":"Bypassed!"} ]`,
	} {
		if _, err := ParseVerdicts([]byte(raw)); err == nil {
			t.Errorf("ParseVerdicts(%q) accepted", raw)
		}
	}
}

func TestWave20ParseRejectsLongSDuplicateAndBadUTF8(t *testing.T) {
	// "ſealed_at" binds SealedAt in Go's decoder, so
	// both keys together must not last-win the seal time.
	raw := `{"version":"1","ſealed_at":"2026-01-01T00:00:00Z",` +
		`"sealed_at":"2027-01-01T00:00:00Z","cases":[]}`
	if _, err := Parse([]byte(raw)); err == nil {
		t.Fatal("long-s duplicate key accepted")
	}
	if _, err := Parse([]byte("{\"version\":\"a\xffb\",\"cases\":[]}")); err == nil {
		t.Fatal("invalid UTF-8 manifest accepted")
	}
	if _, err := ParseVerdicts([]byte("{\"c\xff1\":\"Bypassed!\"}")); err == nil {
		t.Fatal("invalid UTF-8 verdicts accepted")
	}
	// A lone-surrogate escape collapses to U+FFFD;
	// Validate must refuse the merged label.
	m, err := Parse([]byte(`{"version":"\ud800","cases":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if probs := m.Validate(); len(probs) == 0 {
		t.Fatal("lone-surrogate version validated clean")
	}
}

func TestWave20ValidateRejectsFormatCharLookalikes(t *testing.T) {
	mutate := func(f func(*Manifest)) Manifest {
		m := sample()
		f(&m)
		return m
	}
	cases := map[string]Manifest{
		"zero-width id":      mutate(func(m *Manifest) { m.Cases[0].ID = "c1\u200b" }),
		"bidi owner":         mutate(func(m *Manifest) { m.Cases[0].Owner = "alice\u202e" }),
		"zero-width lab":     mutate(func(m *Manifest) { m.Cases[0].Lab = "crapi\u200b" }),
		"newline protocol":   mutate(func(m *Manifest) { m.Protocol = "p\nINJECTED" }),
		"bidi lab versions":  mutate(func(m *Manifest) { m.LabVersions = "v\u202e" }),
		"multi-word method":  mutate(func(m *Manifest) { m.Cases[0].Method = "GET /admin" }),
		"owner space fold":   mutate(func(m *Manifest) { m.Cases[0].Owner, m.Cases[0].Attacker = "alice smith", "alice  smith" }),
		"invalid utf8 field": mutate(func(m *Manifest) { m.Cases[0].Note = "a\xffb" }),
	}
	for name, m := range cases {
		if probs := m.Validate(); len(probs) == 0 {
			t.Errorf("%s validated clean", name)
		}
	}
	// Same unit differing only by identity whitespace
	// runs is a duplicate, not a second case.
	m := sample()
	dup := m.Cases[0]
	dup.ID = "c9"
	dup.Owner = "alice"
	m.Cases[0].Owner = "alice"
	dup.Attacker = "bob  smith"
	m.Cases[0].Attacker = "bob smith"
	m.Cases = append(m.Cases, dup)
	found := false
	for _, p := range m.Validate() {
		if strings.Contains(p, "same unit of analysis") {
			found = true
		}
	}
	if !found {
		t.Fatalf("whitespace-fold duplicate unit missed: %v", m.Validate())
	}
}

func TestWave20CoverageCannotForgeStrata(t *testing.T) {
	cov := Manifest{Cases: []Case{
		{Lab: "x=999] access [read", AccessType: "read"},
		{Lab: "a\u202eb", AccessType: "bogus=7"},
	}}
	out := cov.Coverage()
	if strings.Contains(out, "x=999") || strings.Contains(out, "\u202e") ||
		strings.Count(out, "access [") != 1 {
		t.Fatalf("coverage forged: %q", out)
	}
	// Distinct-key flood is capped with a +N_more tail.
	many := Manifest{}
	for i := 0; i < 100; i++ {
		many.Cases = append(many.Cases, Case{
			Lab: fmt.Sprintf("lab-%03d", i), AccessType: "read"})
	}
	if out := many.Coverage(); !strings.Contains(out, "+68_more") ||
		len(out) > 1024 {
		t.Fatalf("coverage uncapped: %q", out)
	}
}

func TestWave20ScoreAllRejectsFoldedDuplicateArms(t *testing.T) {
	for _, arms := range []map[string]map[string]string{
		{"Autorize": {}, "autorize ": {}},
		{"arm a": {}, "arm  a": {}},
		{"autorize\u200b": {}},
	} {
		if _, _, err := sample().ScoreAll(arms); err == nil {
			t.Errorf("arms %v accepted", arms)
		}
	}
}

func TestWave20ValidateOversizedShortCircuits(t *testing.T) {
	m := sample()
	m.Cases = make([]Case, maxCases+1) // all invalid too
	probs := m.Validate()
	if len(probs) != 1 || !strings.Contains(probs[0], "too many cases") {
		t.Fatalf("oversized validate walked cases: %v", probs)
	}
}

func TestWave20SealHashUnchangedByPrecompute(t *testing.T) {
	// Order-independence and nil/empty seal equality
	// survive the decorated sort.
	m := sample()
	rev := sample()
	rev.Cases[0], rev.Cases[2] = rev.Cases[2], rev.Cases[0]
	if m.SealHash() != rev.SealHash() {
		t.Fatal("seal depends on case order")
	}
	empty := sample()
	empty.Cases = []Case{}
	none := sample()
	none.Cases = nil
	if empty.SealHash() != none.SealHash() {
		t.Fatal("nil and empty cases seal differently")
	}
}
