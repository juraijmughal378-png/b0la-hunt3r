package benchmanifest

// Review 2026-12-28 (wave D): the placeholder exemption
// was prefix-based ("corpus-skeleton*") while the strata
// exemption was tightened to the exact offline skeleton
// shape on 2026-12-27. A live manifest renaming itself
// corpus-skeleton-live therefore validated — and scored
// via ScoreExternal — with the all-zero protocol hash
// and the 1970 placeholder seal, i.e. as a sealed
// benchmark that was never sealed.

import (
	"strings"
	"testing"
)

func TestReview20261228RenamedSkeletonPlaceholderRefused(t *testing.T) {
	for _, version := range []string{
		"corpus-skeleton-live", "corpus-skeleton", "corpus-skeleton-2",
	} {
		m := sample() // live labs, not offline-corpus
		m.Version = version
		m.ProtocolHash = strings.Repeat("0", 64)
		m.SealedAt = "1970-01-01T00:00:00Z"
		probs := strings.Join(m.Validate(), "\n")
		if !strings.Contains(probs, "placeholder") {
			t.Errorf("version %q: problems = %q, want placeholder refusal", version, probs)
		}
		if _, err := m.ScoreExternal(map[string]string{"c1": "Bypassed!"}); err == nil {
			t.Errorf("version %q: ScoreExternal scored an unsealed placeholder manifest", version)
		}
	}
	// Exact skeleton shape stays exempt (positive control):
	// the offline corpus skeleton must still validate.
	skel := sample()
	skel.Version = "corpus-skeleton-1"
	skel.ProtocolHash = strings.Repeat("0", 64)
	skel.SealedAt = "1970-01-01T00:00:00Z"
	for i := range skel.Cases {
		skel.Cases[i].Lab = "offline-corpus"
	}
	if probs := skel.Validate(); len(probs) != 0 {
		t.Errorf("exact skeleton problems: %v", probs)
	}
	// A renamed skeleton with a real hash and seal date is
	// a normal manifest and validates (positive control).
	live := sample()
	live.Version = "corpus-skeleton-live"
	if probs := live.Validate(); len(probs) != 0 {
		t.Errorf("sealed renamed manifest problems: %v", probs)
	}
}
