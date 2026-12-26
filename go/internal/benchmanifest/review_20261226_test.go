package benchmanifest

// Adversarial review 2026-12-26 (wave 4): benchmark
// scoring honesty. Offline label scoring only; no
// Autorize was run and none is claimed.

import (
	"strings"
	"testing"
)

// A Cyrillic/Greek homoglyph spelling is the same
// identity, lab or arm to every human reader, so it
// must not dodge the owner/attacker, duplicate-unit
// or duplicate-arm checks the plain spelling trips
// (the full-width/combining/long-s fold of
// 2026-12-25, extended to look-alike scripts).
func TestReview20261226HomoglyphIdentityLabArm(t *testing.T) {
	m := sample()
	m.Cases[0].Attacker = "аlice" // Cyrillic а
	if probs := strings.Join(m.Validate(), "\n"); !strings.Contains(probs, "owner/attacker") {
		t.Errorf("homoglyph attacker vs owner alice validated: %v", m.Validate())
	}
	m = sample()
	dup := m.Cases[0]
	dup.ID = "c9"
	dup.Lab = "сrapi" // Cyrillic с
	m.Cases = append(m.Cases, dup)
	if probs := strings.Join(m.Validate(), "\n"); !strings.Contains(probs, "same unit") {
		t.Errorf("homoglyph lab duplicate unit validated: %v", m.Validate())
	}
	arms := map[string]map[string]string{"autorize": {}, "аutorize": {}}
	if _, _, err := sample().ScoreAll(arms); err == nil {
		t.Error("homoglyph duplicate arm scored as two arms")
	}
	if probs := sample().Validate(); len(probs) != 0 {
		t.Errorf("sample refused: %v", probs)
	}
}

// Case IDs differing only by separator (case-1 /
// case_1 / case.1 / case1) are one ID to the verdict
// JSON-map importer, which already refuses them as
// duplicates; sealing or importing both here would
// make the sealed set unscorable in that shape and
// ambiguous in every other.
func TestReview20261226SeparatorFoldCaseIDs(t *testing.T) {
	for _, second := range []string{"c_1", "c.1", "c1"} {
		m := sample()
		m.Cases[1].ID = second // folds onto c1 (c-1 family: c1)
		m.Cases[0].ID = "c-1"
		if probs := strings.Join(m.Validate(), "\n"); !strings.Contains(probs, "duplicate case id") {
			t.Errorf("separator-fold ID %q vs c-1 validated: %v", second, m.Validate())
		}
	}
	if _, err := ParseVerdicts([]byte(
		`{"c-1":"Bypassed!","c_1":"Is enforced!"}`)); err == nil {
		t.Error("separator-fold verdict IDs accepted")
	}
	// Identity labels fold the same way.
	m := sample()
	m.Cases[0].Owner, m.Cases[0].Attacker = "alice-smith", "alice_smith"
	if probs := strings.Join(m.Validate(), "\n"); !strings.Contains(probs, "owner/attacker") {
		t.Errorf("separator-fold attacker validated: %v", m.Validate())
	}
}

// Coverage must not count an unlabelled case as
// "not vulnerable" (that inflates the safe stratum
// of an unsealed manifest), must stay one line
// against U+2028/U+2029, and must not split one
// displayed lab into two identical-looking strata.
func TestReview20261226CoverageHonesty(t *testing.T) {
	m := Manifest{Cases: []Case{
		{Lab: "a b", AccessType: "read", Vulnerable: boolp(true)},
		{Lab: "a=b", AccessType: "read", Vulnerable: boolp(false)},
		{Lab: "lab\u2028forged", AccessType: "write"},
	}}
	out := m.Coverage()
	if !strings.Contains(out, "1 vulnerable / 1 not") ||
		!strings.Contains(out, "1 unlabelled") {
		t.Errorf("unlabelled counted as safe: %q", out)
	}
	if strings.ContainsAny(out, "\u2028\u2029") {
		t.Errorf("coverage carries line separator: %q", out)
	}
	if !strings.Contains(out, "a_b=2") || strings.Count(out, "a_b=") != 1 {
		t.Errorf("sanitised lab strata split: %q", out)
	}
	// A sealed field carrying U+2028 is refused, like
	// the other line-forging characters.
	s := sample()
	s.Cases[0].Lab = "crapi\u2028forged"
	if probs := strings.Join(s.Validate(), "\n"); !strings.Contains(probs, "control/format") {
		t.Errorf("U+2028 lab validated: %v", s.Validate())
	}
}

// Positive control: the sample manifest scores
// exactly as before.
func TestReview20261226SampleScoreUnchanged(t *testing.T) {
	sc, err := sample().ScoreExternal(map[string]string{
		"c1": "Bypassed!", "c2": "Bypassed!", "c3": "Is enforced??",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sc.TP != 1 || sc.FP != 1 || sc.FN != 1 || sc.TN != 0 ||
		sc.Indeterminate != 1 || sc.Missing != 0 || sc.Flags != 3 {
		t.Fatalf("sample score changed: %+v", sc)
	}
	if sc.Precision == nil || *sc.Precision != 0.5 ||
		sc.Recall == nil || *sc.Recall != 0.5 ||
		sc.FlagsPerTP == nil || *sc.FlagsPerTP != 3 {
		t.Fatalf("sample ratios changed: %+v", sc)
	}
	if cov := sample().Coverage(); !strings.HasPrefix(cov,
		"3 case(s), 2 vulnerable / 1 not;") || strings.Contains(cov, "unlabelled") {
		t.Errorf("sample coverage changed: %q", cov)
	}
}
