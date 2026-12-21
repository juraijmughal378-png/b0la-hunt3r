package signals

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Wave 25 BN hardening: cleanSignalField enumerated only
// some format characters (zero-width, bidi, soft hyphen,
// BOM), so tag characters, variation selectors, the
// combining grapheme joiner, Hangul fillers and other
// invisible classes reached the rendered roll-up — an
// invisible payload channel in Subject/Detail, exactly
// what models/sarif already strip. isSignalControl now
// takes the whole Cf class plus the non-Cf invisible
// classes; printable text, combining marks and ordinary
// spaces stay byte-identical.

func TestWave25BNCleanSignalFieldInvisibleClasses(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		// Tag characters (invisible ASCII smuggling).
		{"alice\U000e0041\U000e0062bob", "alicebob"},
		{"a\U000e0001b\U000e007fc", "abc"},
		// Variation selectors, incl. the supplement block.
		{"a\ufe0fb\ufe00c", "abc"},
		{"a\U000e0100b\U000e01efc", "abc"},
		// Deprecated format controls and annotation marks.
		{"a\u206ab\u206fc", "abc"},
		{"a\ufff9b\ufffac\ufffbd\ufffce", "abcde"},
		// Shorthand / musical format controls (Cf).
		{"a\U0001bca0b\U0001d173c", "abc"},
		// Combining grapheme joiner, Khmer/Mongolian marks.
		{"a\u034fb\u17b4c\u17b5d", "abcd"},
		{"a\u180bb\u180cc\u180dd\u180fe", "abcde"},
		// Hangul fillers and the braille blank render blank.
		{"a\u115fb\u1160c\u3164d\uffa0e\u2800f", "abcdef"},
		// Printable text is verbatim: combining accents,
		// Indic vowel signs, CJK, Arabic, NBSP/em space.
		{"cafe\u0301 \u0915\u093f \u4e2d\u6587 \u0633\u0644\u0627\u0645", "cafe\u0301 \u0915\u093f \u4e2d\u6587 \u0633\u0644\u0627\u0645"},
		{"a\u00a0b\u2003c", "a\u00a0b\u2003c"},
		{"GET /api/orders/{id} — café", "GET /api/orders/{id} — café"},
	} {
		if got := cleanSignalField(tc.in); got != tc.want {
			t.Errorf("cleanSignalField(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if isSignalControl('a') || isSignalControl('\ufffd') || isSignalControl('\u0301') {
		t.Error("printable/combining runes must not be signal controls")
	}
	if !isSignalControl('\u2028') || !isSignalControl('\u2029') {
		t.Error("line/paragraph separators must be signal controls")
	}
}

// Sweep: no rune in the BMP or the tag/VS planes survives
// cleaning as a control, output stays valid UTF-8, and
// cleaning is idempotent — so a second pass (or a second
// renderer) can never resurrect a hidden character.
func TestWave25BNCleanSignalFieldSweep(t *testing.T) {
	for start := rune(0); start < 0x30000; start += 4096 {
		var b strings.Builder
		for r := start; r < start+4096; r++ {
			b.WriteRune(r)
		}
		once := cleanSignalField(b.String())
		if !utf8.ValidString(once) {
			t.Fatalf("chunk %#x: cleaned output not valid UTF-8", start)
		}
		for _, r := range once {
			if isSignalControl(r) {
				t.Fatalf("chunk %#x: control %U survived cleaning", start, r)
			}
		}
		if twice := cleanSignalField(once); twice != once {
			t.Fatalf("chunk %#x: cleaning not idempotent", start)
		}
	}
}
