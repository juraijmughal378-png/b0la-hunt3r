package bfla

import (
	"errors"
	"testing"
)

// Review 2026-12-29 (lane A): validate() compared admin
// and low labels with exact equality only, so a case,
// fullwidth or lookalike spelling of the admin label
// passed pre-traffic validation; JudgeRun's fold refused
// only after the privileged replay had already run.
// Distinctness must fold like proofcontract, up front.
func TestReview20261229SelfSpellingLabelsRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	base := hardeningInput(srv)
	for _, low := range []string{
		base.Admin.Label + "\u0301",
		"\uff41" + base.Admin.Label[1:],
		"\u0430" + base.Admin.Label[1:],
	} {
		in := hardeningInput(srv)
		in.Low.Label = low
		if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("low label %q (admin %q spelling) accepted: %v",
				low, base.Admin.Label, err)
		}
	}
	// Positive control: the genuine distinct pair passes.
	if err := base.validate(); err != nil {
		t.Errorf("distinct labels refused: %v", err)
	}
}
