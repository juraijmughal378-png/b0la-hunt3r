package scope

// Hardening extra wave31, reviewer second pass over wave4:
// wave4's enumerated invisible-rune list missed the rest
// of category Cf, C1 controls, variation-selector
// supplement and invalid UTF-8 — all approved verbatim
// into downstream requests, logs and evidence.

import "testing"

func TestWave31InvisibleAndInvalidRefused(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		"http://localhost/a\x80b",       // C1 control
		"http://localhost/a\x9bb",       // CSI
		"http://localhost/a\xffb",       // invalid UTF-8
		"http://localhost/\xff",         // invalid UTF-8
		"http://localhost/a\U000e0068b", // tag character
		"http://localhost/a\U000e0100b", // VS supplement
		"http://localhost/a\u034fb",     // combining grapheme joiner
		"http://localhost/a\u0600b",     // Cf format
		"http://localhost/a\u070fb",     // Cf format
		"http://localhost/a\ufff9b",     // interlinear annotation
		"http://localhost/a\u17b4b",     // invisible vowel inherent
		"http://localhost/a\u200db",     // ZWJ (already wave4)
		"http://local\U000e0068host/",   // tag in host
		"localhost/a\x9bb",              // bare-host form too
	} {
		assertRefused(t, s, target)
	}
	// Ordinary Unicode and percent-encoded forms stay allowed.
	assertAllowed(t, s, "http://localhost/café")
	assertAllowed(t, s, "http://localhost/🐉")
	assertAllowed(t, s, "http://localhost/a%9bb?q=%ff")
	assertAllowed(t, s, "http://localhost:3000/path?x=1#frag")
}
