package idanalysis

import (
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

// Hardening tests: boundary conditions around the enumerable vs
// unguessable distinction, determinism, and empty/degenerate input.
// Documented contract (package doc + models.IdFamilyProfile):
// Predictable is true ONLY for dense sequential integers; uuid, hex
// and token families are unguessable by counting; no shape covering
// >=60% of a family means "mixed".

func TestHardeningEmptyInput(t *testing.T) {
	for _, ids := range [][]string{nil, {}} {
		profile := ProfileFamily("GET /api/things/{id}", ids)
		if profile.Family != "GET /api/things/{id}" {
			t.Fatalf("family = %q, want preserved verbatim", profile.Family)
		}
		if profile.Count != 0 {
			t.Fatalf("count = %d, want 0", profile.Count)
		}
		if profile.Predictable {
			t.Fatal("empty family must never be predictable")
		}
		if profile.EntropyBits != 0 {
			t.Fatalf("entropy = %v, want 0", profile.EntropyBits)
		}
		if len(profile.Sample) != 0 {
			t.Fatalf("sample = %v, want empty", profile.Sample)
		}
		if profile.MinID != "" || profile.MaxID != "" {
			t.Fatalf("min/max = %q/%q, want empty", profile.MinID, profile.MaxID)
		}
		// NOTE: Kind and Note are intentionally not asserted here.
		// Empty input currently yields Kind="" and Note="", which is
		// not one of the documented kinds; reported as a bug rather
		// than encoded as expected behaviour.
	}

	// A family of empty strings is degenerate but must not panic or
	// claim predictability.
	profile := ProfileFamily("GET /api/x/{id}", []string{"", ""})
	if profile.Count != 2 || profile.Predictable || profile.EntropyBits != 0 {
		t.Fatalf("empty-string family = %+v", profile)
	}
	if profile.Kind != "other" || profile.Note == "" {
		t.Fatalf("empty-string kind/note = %q/%q, want other with note", profile.Kind, profile.Note)
	}
}

func TestHardeningProfileFamiliesEmptyMap(t *testing.T) {
	profiles := ProfileFamilies(ownership.NewOwnershipMap())
	if len(profiles) != 0 {
		t.Fatalf("profiles = %v, want none for an empty map", profiles)
	}
}

func TestHardeningSequentialDensityBoundaries(t *testing.T) {
	cases := []struct {
		name        string
		ids         []string
		kind        string
		predictable bool
	}{
		// Density exactly 0.5 (4 values over span 8) is sequential:
		// the threshold is >=, not >.
		{"density exactly half", []string{"1", "2", "3", "8"}, "sequential", true},
		// Just below half (4 over span 9) is only numeric.
		{"density just below half", []string{"1", "2", "3", "9"}, "numeric", false},
		// Exactly three dense values is the minimum sample.
		{"three dense", []string{"10", "11", "13"}, "sequential", true},
		// Two perfectly dense values are still too few.
		{"two dense", []string{"10", "11"}, "numeric", false},
		{"one value", []string{"10"}, "numeric", false},
		// Gaps of one throughout: 3 over span 5 = 0.6 density.
		{"every other id", []string{"100", "102", "104"}, "sequential", true},
		// Same count, wide span: sparse.
		{"wide span", []string{"100", "200", "300"}, "numeric", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profile := ProfileFamily("GET /api/things/{id}", tc.ids)
			if profile.Kind != tc.kind {
				t.Fatalf("kind = %q, want %q", profile.Kind, tc.kind)
			}
			if profile.Predictable != tc.predictable {
				t.Fatalf("predictable = %v, want %v", profile.Predictable, tc.predictable)
			}
			// Min/max are reported for numeric families either way.
			if profile.MinID == "" || profile.MaxID == "" {
				t.Fatalf("min/max = %q/%q, want set", profile.MinID, profile.MaxID)
			}
			if tc.kind == "sequential" && profile.EntropyBits != 0 {
				t.Fatalf("sequential entropy = %v, want 0 (not estimated)", profile.EntropyBits)
			}
		})
	}
}

func TestHardeningDominantShapeThreshold(t *testing.T) {
	uuids := []string{
		"209f5b8b-b06b-4434-8a64-2b7060612186",
		"3f6b2f90-1a2b-4c3d-9e8f-0123456789ab",
	}
	// Exactly 60% dense numeric (3/5) dominates: sequential.
	profile := ProfileFamily("f", append([]string{"41", "42", "43"}, uuids...))
	if profile.Kind != "sequential" || !profile.Predictable {
		t.Fatalf("60%% numeric = %q predictable=%v, want sequential/true", profile.Kind, profile.Predictable)
	}
	// Exactly 60% UUID (3/5) dominates the other way.
	profile = ProfileFamily("f", append(append([]string{}, uuids...),
		"550e8400-e29b-41d4-a716-446655440000", "41", "42"))
	if profile.Kind != "uuid" || profile.Predictable {
		t.Fatalf("60%% uuid = %q predictable=%v, want uuid/false", profile.Kind, profile.Predictable)
	}
	// Below 60% for every shape (2/4 each) is mixed, never predictable,
	// and carries no numeric min/max even though integers are present.
	profile = ProfileFamily("f", append([]string{"41", "42"}, uuids...))
	if profile.Kind != "mixed" || profile.Predictable {
		t.Fatalf("50/50 = %q predictable=%v, want mixed/false", profile.Kind, profile.Predictable)
	}
	if profile.MinID != "" || profile.MaxID != "" {
		t.Fatalf("mixed min/max = %q/%q, want empty", profile.MinID, profile.MaxID)
	}
	if profile.Note == "" {
		t.Fatal("mixed profile must carry its explanatory note")
	}
}

func TestHardeningUnguessableKindsNeverPredictable(t *testing.T) {
	cases := []struct {
		name string
		ids  []string
		kind string
	}{
		{"uuid upper case", []string{"550E8400-E29B-41D4-A716-446655440000"}, "uuid"},
		{"hex exactly 16", []string{"507f1f77bcf86cd7"}, "hex"},
		{"token exactly 16", []string{"LWqdNCx7kjfWsDSH"}, "token"},
		{"short exactly 15", []string{"LWqdNCx7kjfWsDS"}, "short"},
		{"hex-looking but 15", []string{"abcdef123456789"}, "short"},
		{"other punctuation", []string{"id/with/slashes!"}, "other"},
		{"sparse numeric", []string{"3", "400", "9000"}, "numeric"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profile := ProfileFamily("f", tc.ids)
			if profile.Kind != tc.kind {
				t.Fatalf("kind = %q, want %q", profile.Kind, tc.kind)
			}
			if profile.Predictable {
				t.Fatalf("%s must never be predictable (only sequential is)", tc.kind)
			}
			if profile.Note == "" {
				t.Fatalf("%s profile must carry its explanatory note", tc.kind)
			}
			if profile.EntropyBits < 0 {
				t.Fatalf("entropy = %v, want >= 0", profile.EntropyBits)
			}
			if tc.kind != "numeric" && (profile.MinID != "" || profile.MaxID != "") {
				t.Fatalf("%s min/max = %q/%q, want empty", tc.kind, profile.MinID, profile.MaxID)
			}
		})
	}
}

func TestHardeningShapeBoundaries(t *testing.T) {
	cases := map[string]string{
		"":      "other",
		"0":     "numeric",
		"00042": "numeric",
		// A long all-digit string is numeric, not hex/token: the
		// digit check runs first.
		"12345678901234567890":                "numeric",
		"550e8400e29b41d4a716446655440000":    "hex",   // UUID without hyphens
		"550e8400-e29b-41d4-a716-44665544000": "token", // malformed UUID (short tail)
		"-1":                                  "short", // '-' is in the short alphabet
		"+1":                                  "other",
		" 1":                                  "other",
		"1 ":                                  "other",
		"1.0":                                 "other",
		"café":                                "other", // non-ASCII
		strings.Repeat("aB3-", 40):            "token", // very long, no panic
		strings.Repeat("9", 500):              "numeric",
	}
	for id, want := range cases {
		if got := shape(id); got != want {
			t.Errorf("shape(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestHardeningDeterminismAndPermutationInvariance(t *testing.T) {
	sets := [][]string{
		{"45", "41", "44", "42", "43"},
		{
			"3f6b2f90-1a2b-4c3d-9e8f-0123456789ab",
			"209f5b8b-b06b-4434-8a64-2b7060612186",
			"550e8400-e29b-41d4-a716-446655440000",
		},
		{"9000", "3", "400"},
	}
	for _, ids := range sets {
		original := append([]string{}, ids...)
		first := ProfileFamily("f", ids)
		// Same input, same profile, every time.
		for i := 0; i < 5; i++ {
			if again := ProfileFamily("f", ids); !reflect.DeepEqual(first, again) {
				t.Fatalf("repeat profile differs:\n%+v\n%+v", first, again)
			}
		}
		// Reversed input order must not change the profile: kind,
		// sample (sorted), min/max and entropy are order-invariant.
		reversed := make([]string, len(ids))
		for i, id := range ids {
			reversed[len(ids)-1-i] = id
		}
		if permuted := ProfileFamily("f", reversed); !reflect.DeepEqual(first, permuted) {
			t.Fatalf("permuted profile differs:\n%+v\n%+v", first, permuted)
		}
		// The caller's slice is never mutated.
		if !reflect.DeepEqual(ids, original) {
			t.Fatalf("input mutated: %v -> %v", original, ids)
		}
	}
}

func TestHardeningSampleSortedAndCapped(t *testing.T) {
	profile := ProfileFamily("f", []string{"45", "41", "44", "42", "43"})
	if profile.Count != 5 {
		t.Fatalf("count = %d, want 5", profile.Count)
	}
	if want := []string{"41", "42", "43"}; !reflect.DeepEqual(profile.Sample, want) {
		t.Fatalf("sample = %v, want first 3 sorted %v", profile.Sample, want)
	}
	// Sample sort is lexicographic, not numeric: "10" precedes "2".
	profile = ProfileFamily("f", []string{"2", "10", "3"})
	if want := []string{"10", "2", "3"}; !reflect.DeepEqual(profile.Sample, want) {
		t.Fatalf("sample = %v, want lexicographic %v", profile.Sample, want)
	}
	// Fewer than three IDs: the sample is all of them.
	profile = ProfileFamily("f", []string{"b2", "a1"})
	if want := []string{"a1", "b2"}; !reflect.DeepEqual(profile.Sample, want) {
		t.Fatalf("sample = %v, want %v", profile.Sample, want)
	}
}

func TestHardeningLeadingZerosAndOverflowNumerics(t *testing.T) {
	// Leading zeros still parse as the integers they denote.
	profile := ProfileFamily("f", []string{"001", "002", "003"})
	if profile.Kind != "sequential" || !profile.Predictable {
		t.Fatalf("leading zeros = %q predictable=%v, want sequential/true", profile.Kind, profile.Predictable)
	}
	if profile.MinID != "1" || profile.MaxID != "3" {
		t.Fatalf("min/max = %q/%q, want normalised 1/3", profile.MinID, profile.MaxID)
	}

	// Integers too large for int must degrade gracefully: still
	// numeric in shape, never predictable, no bogus min/max.
	huge := "123456789012345678901234567890"
	profile = ProfileFamily("f", []string{huge})
	if profile.Kind != "numeric" || profile.Predictable {
		t.Fatalf("huge numeric = %q predictable=%v, want numeric/false", profile.Kind, profile.Predictable)
	}
	if profile.MinID != "" || profile.MaxID != "" {
		t.Fatalf("huge numeric min/max = %q/%q, want empty", profile.MinID, profile.MaxID)
	}

	// A huge value alongside small ones does not poison min/max or
	// manufacture a sequential verdict from the parseable subset.
	profile = ProfileFamily("f", []string{"1", "2", huge})
	if profile.Kind != "numeric" || profile.Predictable {
		t.Fatalf("mixed huge/small = %q predictable=%v, want numeric/false", profile.Kind, profile.Predictable)
	}
	if profile.MinID != "1" || profile.MaxID != "2" {
		t.Fatalf("min/max = %q/%q, want 1/2", profile.MinID, profile.MaxID)
	}
}

func TestHardeningEveryKindHasDistinctNote(t *testing.T) {
	families := map[string][]string{
		"sequential": {"41", "42", "43"},
		"numeric":    {"3", "400", "9000"},
		"uuid":       {"550e8400-e29b-41d4-a716-446655440000"},
		"hex":        {"507f1f77bcf86cd799439011"},
		"token":      {"LWqdNCx7kjfWsDSHoqx2TJ"},
		"short":      {"abc123"},
		"mixed":      {"12", "550e8400-e29b-41d4-a716-446655440000", "507f1f77bcf86cd799439011"},
		"other":      {"!!!"},
	}
	seen := map[string]string{}
	for wantKind, ids := range families {
		profile := ProfileFamily("f", ids)
		if profile.Kind != wantKind {
			t.Fatalf("kind = %q, want %q", profile.Kind, wantKind)
		}
		if profile.Note == "" {
			t.Fatalf("kind %q has an empty note", wantKind)
		}
		if other, dup := seen[profile.Note]; dup {
			t.Fatalf("kinds %q and %q share a note", other, wantKind)
		}
		seen[profile.Note] = wantKind
		// Predictable is exclusive to sequential.
		if profile.Predictable != (wantKind == "sequential") {
			t.Fatalf("kind %q predictable = %v", wantKind, profile.Predictable)
		}
	}
}

func TestHardeningEntropyProperties(t *testing.T) {
	// Rounded to one decimal place, deterministic, non-negative.
	ids := []string{"LWqdNCx7kjfWsDSHoqx2TJ", "Ab3dEf9hJk2mNp4qRs6tUv8"}
	profile := ProfileFamily("f", ids)
	if profile.EntropyBits <= 0 {
		t.Fatalf("token entropy = %v, want > 0", profile.EntropyBits)
	}
	if math.Abs(profile.EntropyBits*10-math.Round(profile.EntropyBits*10)) > 1e-9 {
		t.Fatalf("entropy = %v, want rounded to 0.1 bits", profile.EntropyBits)
	}
	if again := entropyBits(ids); again != profile.EntropyBits {
		t.Fatalf("entropyBits repeat = %v, want %v", again, profile.EntropyBits)
	}
	// A single repeated character carries no per-character entropy,
	// however long the ID is.
	if got := entropyBits([]string{strings.Repeat("a", 64)}); got != 0 {
		t.Fatalf("repeated-char entropy = %v, want 0", got)
	}
	// More varied IDs of the same length estimate higher.
	low := entropyBits([]string{"abababababababab"})
	high := entropyBits([]string{"aB3dEf9hJk2mNp4q"})
	if !(high > low) {
		t.Fatalf("entropy varied %v should exceed repetitive %v", high, low)
	}
}

func TestHardeningProfileFamiliesSortedAndDeduplicated(t *testing.T) {
	omap := ownership.NewOwnershipMap()
	// Observe families out of alphabetical order, and the same
	// objects twice: profiles come back in family-name order with
	// each ID counted once.
	observe(omap, "alice", "http://127.0.0.1:3000/api/zebra",
		`{"zebra":[{"id":1},{"id":2},{"id":3}]}`)
	observe(omap, "alice", "http://127.0.0.1:3000/api/apple",
		`{"apple":[{"id":"550e8400-e29b-41d4-a716-446655440000"}]}`)
	observe(omap, "alice", "http://127.0.0.1:3000/api/zebra",
		`{"zebra":[{"id":1},{"id":2},{"id":3}]}`)

	profiles := ProfileFamilies(omap)
	if len(profiles) != 2 {
		t.Fatalf("profiles = %+v, want 2 families", profiles)
	}
	if profiles[0].Family != "api/apple" || profiles[1].Family != "api/zebra" {
		t.Fatalf("family order = %q, %q, want api/apple then api/zebra",
			profiles[0].Family, profiles[1].Family)
	}
	if profiles[1].Count != 3 || profiles[1].Kind != "sequential" {
		t.Fatalf("zebra = count %d kind %q, want 3 sequential (deduplicated)",
			profiles[1].Count, profiles[1].Kind)
	}
	// Deterministic across calls despite map iteration order inside.
	for i := 0; i < 5; i++ {
		if again := ProfileFamilies(omap); !reflect.DeepEqual(profiles, again) {
			t.Fatalf("ProfileFamilies not deterministic:\n%+v\n%+v", profiles, again)
		}
	}
}
