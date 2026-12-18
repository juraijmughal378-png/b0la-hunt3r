package verdictbench

import "testing"

func TestManifestSkeletonValidates(t *testing.T) {
	m := ManifestSkeleton()
	if probs := m.Validate(); len(probs) != 0 {
		t.Fatalf("skeleton problems: %v", probs)
	}
	if len(m.Cases) != len(Corpus()) {
		t.Fatalf("cases %d != corpus %d", len(m.Cases), len(Corpus()))
	}
	sc, err := m.ScoreExternal(map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if sc.Missing != len(m.Cases) {
		t.Fatalf("missing=%d want %d", sc.Missing, len(m.Cases))
	}
}
