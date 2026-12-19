package idanalysis

import (
	"strings"
	"testing"
)

// 2026-12-19 hardening: leakage through Sample/Family, prefixed
// sequential false negatives, spelling-variant double counting.

func TestH19SampleNeverLeaksSecretShapes(t *testing.T) {
	secrets := []string{
		"sk-live-FAKESECRET123456",
		"ghp_FAKESECRET1234567890",
		"AKIAFAKESECRET1234",
		"alice@example.test",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.FAKEsignature123",
		"password=FAKESECRET123",
		"token=Ab3dEf6hIjKlMnOpQrStUvWx",
		"Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789", // 36-char mixed token
	}
	for _, secret := range secrets {
		p := ProfileFamily("api/things/{id}", []string{secret})
		for _, s := range p.Sample {
			if strings.Contains(s, "FAKE") || strings.Contains(s, "alice@example") ||
				strings.Contains(s, "Ab3dEf6h") {
				t.Errorf("sample leaked %q as %q", secret, s)
			}
		}
	}
	// Ordinary IDs stay inspectable: numeric, UUID, ObjectId hex,
	// short slug and a 22-char token sample are the point of Sample.
	p := ProfileFamily("api/things/{id}", []string{
		"42", "550e8400-e29b-41d4-a716-446655440000",
		"507f1f77bcf86cd799439011",
	})
	joined := strings.Join(p.Sample, ",")
	for _, want := range []string{"42", "550e8400", "507f1f77"} {
		if !strings.Contains(joined, want) {
			t.Errorf("ordinary sample %q lost %q", joined, want)
		}
	}
}

func TestH19FamilyAndSampleControlCharsNeutralised(t *testing.T) {
	p := ProfileFamily("api/things/{id}\nFAKE kind: sequential",
		[]string{"abc\nFAKE predictable: yes", "x\u202ey", "41"})
	if strings.ContainsAny(p.Family, "\n\u202e") {
		t.Errorf("family carries control/bidi: %q", p.Family)
	}
	for _, s := range p.Sample {
		if strings.ContainsAny(s, "\n\u202e") {
			t.Errorf("sample carries control/bidi: %q", s)
		}
	}
	// A token riding in the family template folds like every other
	// module's template rendering.
	p = ProfileFamily("api/reset/Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789/{id}",
		[]string{"41"})
	if strings.Contains(p.Family, "Ab3dEf6h") {
		t.Errorf("family leaked token segment: %q", p.Family)
	}
	// Oversized IDs are truncated in the sample, not printed whole.
	p = ProfileFamily("api/things/{id}", []string{strings.Repeat("aB3-", 5000)})
	if len(p.Sample) != 1 || len(p.Sample[0]) > 80 {
		t.Errorf("oversized sample len = %d, want bounded", len(p.Sample[0]))
	}
}

func TestH19PrefixedSequentialIsPredictable(t *testing.T) {
	for _, ids := range [][]string{
		{"usr_41", "usr_42", "usr_43", "usr_44"},
		{"ORD-1001", "ORD-1002", "ORD-1003"},
		{"inv-2026-001", "inv-2026-002", "inv-2026-003"},
		{"-3", "-2", "-1"},
	} {
		p := ProfileFamily("api/things/{id}", ids)
		if p.Kind != "sequential" || !p.Predictable {
			t.Errorf("%v = kind %q predictable %v, want sequential/true",
				ids, p.Kind, p.Predictable)
		}
		if p.MinID == "" || p.MaxID == "" {
			t.Errorf("%v min/max empty", ids)
		}
	}
	// Sparse prefixed integers: numeric, not predictable.
	p := ProfileFamily("api/things/{id}", []string{"usr_3", "usr_400", "usr_9000"})
	if p.Kind != "numeric" || p.Predictable {
		t.Errorf("sparse prefixed = %q/%v, want numeric/false", p.Kind, p.Predictable)
	}
	// Different prefixes are not one sequence.
	p = ProfileFamily("api/things/{id}", []string{"a1", "b2", "c3"})
	if p.Predictable {
		t.Errorf("differing prefixes predictable: %+v", p)
	}
	// Random token suffixes sharing a prefix are not sequential:
	// trailing digits sparse/absent.
	p = ProfileFamily("api/things/{id}",
		[]string{"usr_x9k2", "usr_m7q4", "usr_z3w8"})
	if p.Predictable {
		t.Errorf("random suffixes predictable: %+v", p)
	}
}

func TestH19SpellingVariantsCountOnce(t *testing.T) {
	// UUID/hex case variants are one ID.
	p := ProfileFamily("f", []string{
		"550E8400-E29B-41D4-A716-446655440000",
		"550e8400-e29b-41d4-a716-446655440000",
	})
	if p.Count != 1 {
		t.Errorf("uuid case variants count = %d, want 1", p.Count)
	}
	p = ProfileFamily("f", []string{"507F1F77BCF86CD799439011", "507f1f77bcf86cd799439011"})
	if p.Count != 1 {
		t.Errorf("hex case variants count = %d, want 1", p.Count)
	}
	// Leading-zero sample is permutation-invariant (canonical form).
	a := ProfileFamily("f", []string{"007", "8", "9"})
	b := ProfileFamily("f", []string{"9", "8", "007"})
	if strings.Join(a.Sample, ",") != strings.Join(b.Sample, ",") {
		t.Errorf("sample order-dependent: %v vs %v", a.Sample, b.Sample)
	}
	// Fullwidth digits are digits (Python isdigit mirror).
	p = ProfileFamily("f", []string{"４１", "４２", "４３"})
	if p.Kind != "sequential" || !p.Predictable {
		t.Errorf("fullwidth digits = %q/%v, want sequential/true", p.Kind, p.Predictable)
	}
	// Zero-width inside a numeric ID does not hide it.
	p = ProfileFamily("f", []string{"4\u200b1", "42", "43"})
	if p.Kind != "sequential" || !p.Predictable {
		t.Errorf("zero-width numeric = %q/%v, want sequential/true", p.Kind, p.Predictable)
	}
}

func TestH19ShapeAdditions(t *testing.T) {
	cases := map[string]string{
		"{550e8400-e29b-41d4-a716-446655440000}":         "uuid",
		"urn:uuid:550e8400-e29b-41d4-a716-446655440000":  "uuid",
		"Ab3dEf9hJk2mNp4qRs6tUv8=":                       "token", // base64 padded
		"Ab3d+Ef9h/Jk2mNp4qRs6tUv":                       "token", // base64 alphabet
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature": "token", // JWT-shaped
	}
	for id, want := range cases {
		if got := shape(id); got != want {
			t.Errorf("shape(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestH19ProfileFamiliesNilMap(t *testing.T) {
	if got := ProfileFamilies(nil); len(got) != 0 {
		t.Errorf("nil map profiles = %v, want none", got)
	}
}
