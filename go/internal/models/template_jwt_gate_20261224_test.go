package models

import "testing"

// Allocation-free isJWTShapedSegment (2026-12-24) must keep
// the Split form's exact verdicts, including dot counts,
// padding trim, unsigned-JWT empty signature, and the
// long mixed-case fallback.
func TestIsJWTShapedSegmentGateEquivalence(t *testing.T) {
	cases := []struct {
		segment string
		want    bool
	}{
		{"items", false},
		{"12345", false},
		{"file.json", false},
		{"a.b.c.d", false},
		{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart", true},
		{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.", true},
		{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart==", true},
		{"abcd.efgh.ijkl", false}, // short, no eyJ, under 40
		{"Abcd1234.Efgh5678.Ijkl9012Mnop3456Qrst7890", true},
		{"abcd1234.efgh5678.ijkl9012mnop3456qrst7890", false}, // no upper
		{"eyJ.efgh.ijkl", false},                              // header part too short after trim? eyJ is 3 <4
		{".efgh.ijkl", false},
		{"abcd..ijkl", false},
		{"abcd.efgh.", false}, // empty sig without eyJ
		{"ab+d.efgh.ijkl", false},
		{"ab-d_efgh.ijkl.mnop", false},
	}
	for _, tc := range cases {
		if got := isJWTShapedSegment(tc.segment); got != tc.want {
			t.Errorf("isJWTShapedSegment(%q) = %v, want %v", tc.segment, got, tc.want)
		}
	}
}

func BenchmarkIsTokenPathSegmentDotless(b *testing.B) {
	segments := []string{"items", "family12", "123456", "owner_id", "documents"}
	b.ReportAllocs()
	for n := 0; n < b.N; n++ {
		for _, s := range segments {
			_ = IsTokenPathSegment(s)
		}
	}
}
