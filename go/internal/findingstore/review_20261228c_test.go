package findingstore

import (
	"strings"
	"testing"
)

// Review 2026-12-28 third pass: invisible runes other
// than ZWSP/BOM inside an identity field — soft hyphen,
// word joiner, tag characters, blank fillers — split one
// hole into two fingerprints and persisted invisibly in
// the stored label (report spoofing), though they render
// as nothing and the plain spelling is the same identity.
// Sibling surfaces already treat this set as invisible;
// identity canonicalisation only dropped U+200B/U+FEFF.
func TestReview20261228cInvisibleIdentityRunesDedupe(t *testing.T) {
	base := Finding{Title: "x", Class: "object_read",
		OwnerLabel: "alice", AccessedAs: "bob", Method: "GET",
		URL: "https://h.test/api/orders/1", Reportable: true}
	for _, tc := range []struct {
		name   string
		mutate func(*Finding)
	}{
		{"soft hyphen owner", func(f *Finding) { f.OwnerLabel = "ali\u00adce" }},
		{"word joiner owner", func(f *Finding) { f.OwnerLabel = "ali\u2060ce" }},
		{"tag char owner", func(f *Finding) { f.OwnerLabel = "ali\U000e0063ce" }},
		{"blank filler owner", func(f *Finding) { f.OwnerLabel = "ali\u3164ce" }},
		{"mongolian vowel sep owner", func(f *Finding) { f.OwnerLabel = "ali\u180ece" }},
		{"word joiner accessed-as", func(f *Finding) { f.AccessedAs = "b\u2060ob" }},
		{"soft hyphen class", func(f *Finding) { f.Class = "object\u00ad_read" }},
		{"word joiner method", func(f *Finding) { f.Method = "G\u2060ET" }},
	} {
		f := base
		tc.mutate(&f)
		if Fingerprint(f) != Fingerprint(base) {
			t.Errorf("%s: invisible rune split fingerprint", tc.name)
		}
	}
	// At rest: the stored label carries no invisible rune,
	// and the plain twin dedupes against it.
	s := New()
	disguised := base
	disguised.OwnerLabel = "ali\u2060\u00adce"
	if !s.Add(disguised) {
		t.Fatal("first add rejected")
	}
	if got := s.All()[0].OwnerLabel; got != "alice" {
		t.Errorf("stored owner = %q, want plain alice (no invisibles at rest)", got)
	}
	if s.Add(base) || s.Len() != 1 {
		t.Errorf("plain twin not deduped: Len=%d", s.Len())
	}
	// Positive controls: ZWNJ is meaningful in identity
	// labels and stays (stored and fingerprint-distinct),
	// and a genuinely different owner stays distinct.
	zwnj := base
	zwnj.OwnerLabel = "ali\u200cce"
	if Fingerprint(zwnj) == Fingerprint(base) {
		t.Error("ZWNJ label must stay fingerprint-distinct")
	}
	s2 := New()
	s2.Add(zwnj)
	if got := s2.All()[0].OwnerLabel; !strings.Contains(got, "\u200c") {
		t.Errorf("stored ZWNJ label = %q, want ZWNJ preserved", got)
	}
	other := base
	other.OwnerLabel = "carol"
	if Fingerprint(other) == Fingerprint(base) {
		t.Error("different owner must stay distinct")
	}
}
