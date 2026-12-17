package idanalysis

import (
	"math"
	"testing"
)

// Wave 57: duplicate observations of one ID do not make
// a family dense or sequential.
func TestWave57DuplicatesDoNotFabricateDensity(t *testing.T) {
	p := ProfileFamily("GET /api/things/{id}",
		[]string{"7", "7", "7", "7"})
	if p.Predictable || p.Kind == "sequential" {
		t.Fatalf("profile = %+v, want not sequential", p)
	}
	if p.Count != 1 {
		t.Fatalf("count = %d, want 1 distinct", p.Count)
	}
	// Leading-zero spellings of one value are one ID.
	p = ProfileFamily("GET /api/things/{id}",
		[]string{"007", "7", "07"})
	if p.Predictable || p.Count != 1 {
		t.Fatalf("profile = %+v, want one distinct ID", p)
	}
}

// Wave 57: span arithmetic must not overflow at int64
// extremes, and huge numeric IDs still profile.
func TestWave57NumericExtremes(t *testing.T) {
	p := ProfileFamily("GET /api/things/{id}",
		[]string{"0", "9223372036854775807", "9223372036854775806"})
	if p.Predictable {
		t.Fatalf("profile = %+v, sparse extremes not predictable", p)
	}
	if p.MinID != "0" || p.MaxID != "9223372036854775807" {
		t.Fatalf("min/max = %q/%q", p.MinID, p.MaxID)
	}
	// Past-int64 values keep the historic degrade:
	// numeric shape, never predictable, no min/max.
	p = ProfileFamily("GET /api/things/{id}", []string{
		"99999999999999999999999999",
		"99999999999999999999999998",
		"99999999999999999999999997",
	})
	if p.Kind != "numeric" || p.Predictable {
		t.Fatalf("profile = %+v, want numeric not predictable", p)
	}
}

// Wave 57: entropy is computed over runes, so multi-byte
// IDs get a sane estimate instead of a deflated one.
func TestWave57EntropyUnicode(t *testing.T) {
	ascii := entropyBits([]string{"abcdabcdabcdabcd"})
	uni := entropyBits([]string{"\u00e9\u00e8\u00ea\u00eb\u00e9\u00e8\u00ea\u00eb\u00e9\u00e8\u00ea\u00eb\u00e9\u00e8\u00ea\u00eb"})
	if math.Abs(ascii-uni) > 0.11 {
		t.Fatalf("entropy ascii=%v unicode=%v, want equal shape", ascii, uni)
	}
}

// Wave 57: profile is permutation-invariant, including
// sample and dominant-kind ties.
func TestWave57PermutationInvariance(t *testing.T) {
	ids := []string{"42", "43", "44",
		"550e8400-e29b-41d4-a716-446655440000",
		"550e8400-e29b-41d4-a716-446655440001"}
	a := ProfileFamily("GET /api/things/{id}", ids)
	rev := []string{ids[4], ids[3], ids[2], ids[1], ids[0]}
	b := ProfileFamily("GET /api/things/{id}", rev)
	if a.Kind != b.Kind || a.Count != b.Count ||
		a.EntropyBits != b.EntropyBits || a.Predictable != b.Predictable {
		t.Fatalf("profiles differ: %+v vs %+v", a, b)
	}
	if len(a.Sample) != len(b.Sample) {
		t.Fatalf("samples differ: %v vs %v", a.Sample, b.Sample)
	}
	for i := range a.Sample {
		if a.Sample[i] != b.Sample[i] {
			t.Fatalf("samples differ: %v vs %v", a.Sample, b.Sample)
		}
	}
}

// Wave 57: padded IDs trim to the ID itself; blank
// observations keep their historic degenerate counting.
func TestWave57PaddedIDsTrimmed(t *testing.T) {
	p := ProfileFamily("GET /api/things/{id}",
		[]string{" 42 ", "43", "44"})
	if p.Count != 3 || p.Kind != "sequential" {
		t.Fatalf("profile = %+v, want sequential trio", p)
	}
}
