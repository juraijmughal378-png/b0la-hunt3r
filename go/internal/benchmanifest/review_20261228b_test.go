package benchmanifest

// Review 2026-12-28 second pass (wave AF, lane 4):
// foldID dropped '-', '_' and '.' but kept the single
// space foldLabel collapses whitespace to, so a label
// spelled with a space dodged every check its
// separator spelling trips: owner "alice smith" vs
// attacker "alice-smith" validated as distinct
// identities, lab "cr api" vs "cr-api" as two units,
// and arms "autorize tuned" vs "autorize-tuned" as
// two fairness arms. Whitespace is a separator in
// these labels, exactly like '-'/'_'/'.'.

import (
	"strings"
	"testing"
)

func TestReview20261228bSpaceSeparatorLabelLaundering(t *testing.T) {
	for _, attacker := range []string{"alice-smith", "alice_smith", "alice.smith", "alicesmith"} {
		m := sample()
		m.Cases[0].Owner, m.Cases[0].Attacker = "alice smith", attacker
		if probs := strings.Join(m.Validate(), "\n"); !strings.Contains(probs, "owner/attacker") {
			t.Errorf("attacker %q vs owner %q validated: %v", attacker, "alice smith", m.Validate())
		}
	}
	m := sample()
	dup := m.Cases[0]
	dup.ID = "c9"
	dup.Lab = "cr-api" // c1's lab is crapi; respell both
	m.Cases[0].Lab = "cr api"
	m.Cases = append(m.Cases, dup)
	if probs := strings.Join(m.Validate(), "\n"); !strings.Contains(probs, "same unit") {
		t.Errorf("space/separator lab duplicate unit validated: %v", m.Validate())
	}
	arms := map[string]map[string]string{"autorize tuned": {}, "autorize-tuned": {}}
	if _, _, err := sample().ScoreAll(arms); err == nil {
		t.Error("space/separator duplicate arm scored as two arms")
	}
	// Positive controls: genuinely distinct spaced
	// labels still validate and score as two arms.
	ok := sample()
	ok.Cases[0].Owner, ok.Cases[0].Attacker = "alice smith", "bob smith"
	if probs := ok.Validate(); len(probs) != 0 {
		t.Errorf("distinct spaced identities refused: %v", probs)
	}
	if _, order, err := sample().ScoreAll(map[string]map[string]string{
		"autorize tuned": {}, "b0la oracle": {},
	}); err != nil || len(order) != 2 {
		t.Errorf("distinct spaced arms refused: order=%v err=%v", order, err)
	}
}
