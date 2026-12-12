package hpp

import "testing"

// Coverage hardening (2026-12-12 extra): unicode escape
// decoding edges (surrogate pairs, lone surrogates, bad
// hex) pinned directly.

func TestParseUnicodeEscapeEdges(t *testing.T) {
	cases := []struct {
		in   string // cursor starts just past the "u"
		want rune
		ok   bool
	}{
		{"0041", 'A', true},
		{"00e9", 'é', true},
		{"d83d\\ude00", '\U0001F600', true}, // surrogate pair
		{"d83dX", 0xFFFD, true},             // lone high surrogate
		{"d83d\\u0041", 0xFFFD, true},       // high + non-low escape
		{"de00", 0xFFFD, true},              // lone low surrogate
		{"zzzz", 0, false},                  // bad hex
		{"041", 0, false},                   // truncated
	}
	for _, tc := range cases {
		s := &jsonScanner{s: tc.in}
		got, ok := s.parseUnicodeEscape()
		if got != tc.want || ok != tc.ok {
			t.Fatalf("parseUnicodeEscape(%q) = %q, %v; want %q, %v",
				tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
