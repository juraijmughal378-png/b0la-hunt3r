package bench

import "testing"

// Review 2026-12-28c (third pass): hasHostileChars rejected
// controls and Cf format characters, but zero-width marks
// in other categories slipped through: variation selectors
// and the combining grapheme joiner (Mn), the Mongolian
// vowel separator U+180E (Mn since Unicode 7), Khmer
// inherent marks, and the Hangul fillers (Lo blanks). A
// path carrying one renders with an invisible split, so an
// echoed read error can disguise which file failed — the
// harm the check exists to stop.
func TestReview20261228cInvisibleMarkPathNamesRejected(t *testing.T) {
	for _, argv := range [][]string{
		{"export\ufe0f.json"}, // variation selector-16
		{"export\u034f.json"}, // combining grapheme joiner
		{"export\u180e.json"}, // Mongolian vowel separator
		{"export\u17b4.json"}, // Khmer inherent aq
		{"export\u3164.json"}, // Hangul filler
		{"export\uffa0.json"}, // halfwidth Hangul filler
		{"--spec", "spec\ufe0e.json", "a.json"},
		{"--spec=spec\u034f.json", "a.json"},
	} {
		if _, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%q) accepted invisible mark in path name", argv)
		}
	}
	// Positive controls: a visible combining accent (an
	// NFD filename) and ordinary non-ASCII names still
	// parse — only invisible marks are hostile.
	args, err := ParseArgs([]string{"--spec", "spe\u0301c.json", "e\u0301xport.json", "plain.json"})
	if err != nil || args.SpecPath != "spe\u0301c.json" || len(args.Exports) != 2 {
		t.Errorf("visible combining-accent paths rejected: %+v, %v", args, err)
	}
}
