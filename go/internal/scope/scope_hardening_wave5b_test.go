package scope

import "testing"

// Wave 5B (invisible-rune review): Hangul fillers, the
// object-replacement character and the unassigned specials
// render as nothing (or as a placeholder box) in logs and
// evidence, so an approved target carrying one reads as a
// different string than the one checked — the same spoofing
// class the Cf/C1/variation-selector refusals already cover.
// A target that really needs one percent-encodes it.
func TestWave5BInvisibleFillerRunesRefused(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		"http://localhost/\u115f",    // Hangul choseong filler
		"http://localhost/\u1160",    // Hangul jungseong filler
		"http://localhost/\u3164",    // Hangul filler
		"http://localhost/\uffa0",    // halfwidth Hangul filler
		"http://localhost/\ufffc",    // object replacement character
		"http://localhost/\u2065",    // unassigned, in the format block
		"http://localhost/x\u115fy",  // glued inside a segment
		"http://localhost/?q=\ufffc", // query spelling too
		"http://localhost/#\u3164",   // fragment spelling too
		"http://local\u115fhost/",    // host spelling
	} {
		assertRefused(t, s, target)
	}
	// Visible non-ASCII path data still passes unchanged, and
	// the percent-encoded spelling of a filler is plain ASCII.
	assertAllowed(t, s, "http://localhost/café")
	assertAllowed(t, s, "http://localhost/%e1%85%9f")
}
