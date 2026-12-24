package canary

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Lane BE (2026-12-24): encoded-echo masking. The
// alignment-2 base64 signatures carried a leading
// character that depends on the second prefix byte
// ("hiMGxh..." only matches when that byte makes the
// group spell 'h'), so "ab"+marker base64-encoded
// ("YWJiMGxh...") was not masked. These tests pin every
// alignment/prefix variant, the hex/percent/entity/
// unicode spellings of an echo, and the private
// controls (non-marker base64 and the hash form stay
// readable).

const encodedEchoMarker = MarkerPrefix + "0123456789abcdef0123456789abcdef"

func encodedEchoWant() string {
	return "canary-sha256:" + Hash(encodedEchoMarker)
}

func TestEncodedEchoBase64Alignments(t *testing.T) {
	upper := strings.ToUpper(encodedEchoMarker)
	prefixes := []string{
		"", "a", "ab", "abc", "abcd", "hello ",
		"\x00", "\x00\x00", "\xff\xff", "xy", "zz",
		"{\"note\":\"", "prefix-text:",
	}
	for _, marker := range []string{encodedEchoMarker, upper} {
		for _, pre := range prefixes {
			for _, suffix := range []string{"", "\"}", " trailing"} {
				plain := pre + marker + suffix
				for name, enc := range map[string]*base64.Encoding{
					"std":    base64.StdEncoding,
					"url":    base64.URLEncoding,
					"rawstd": base64.RawStdEncoding,
					"rawurl": base64.RawURLEncoding,
				} {
					echo := enc.EncodeToString([]byte(plain))
					got := MaskMarkers("field=" + echo + " end")
					want := "field=" + encodedEchoWant() + " end"
					if got != want {
						t.Errorf("%s prefix %q suffix %q marker %q: MaskMarkers = %q, want %q (echo %q)",
							name, pre, suffix, marker, got, want, echo)
					}
				}
			}
		}
	}
}

func TestEncodedEchoBase64GluedAndWrapped(t *testing.T) {
	echo := base64.StdEncoding.EncodeToString([]byte(encodedEchoMarker))
	cases := map[string]string{
		"glued prefix":  "x" + echo,
		"glued suffix":  echo + "xyz", // padding separates; suffix stays, checked below
		"newline wrap":  echo[:20] + "\n" + echo[20:44] + "\n" + echo[44:],
		"space wrap":    echo[:16] + " " + echo[16:],
		"tab wrap":      echo[:16] + "\t" + echo[16:],
		"crlf wrap":     echo[:16] + "\r\n" + echo[16:],
		"zero-width":    echo[:16] + "\u200b" + echo[16:],
		"percent echo":  percentEncode(echo),
		"entity echo":   entityEncode(echo),
		"fullwidth":     fullwidth(echo),
		"unicode esc":   unicodeEscape(echo),
		"percent upper": percentEncode(base64.StdEncoding.EncodeToString([]byte(strings.ToUpper(encodedEchoMarker)))),
	}
	for name, s := range cases {
		want := encodedEchoWant()
		if name == "glued suffix" {
			// The echo's own padding separates it from
			// the glued text, which stays readable.
			want += "=xyz"
		}
		if got := MaskMarkers(s); got != want {
			t.Errorf("%s: MaskMarkers(%q) = %q, want %q", name, s, got, want)
		}
	}
	// Wrapped echo beside benign words: only the echo
	// span is replaced.
	s := "see " + echo[:20] + "\n" + echo[20:] + " done"
	if got, want := MaskMarkers(s), "see "+encodedEchoWant()+" done"; got != want {
		t.Errorf("wrapped beside words: MaskMarkers = %q, want %q", got, want)
	}
}

func TestEncodedEchoHex(t *testing.T) {
	for _, marker := range []string{encodedEchoMarker, strings.ToUpper(encodedEchoMarker)} {
		for _, pre := range []string{"", "ab", "hello "} {
			echo := hex.EncodeToString([]byte(pre + marker))
			for _, s := range []string{echo, strings.ToUpper(echo)} {
				if got := MaskMarkers("f=" + s); got != "f="+encodedEchoWant() {
					t.Errorf("hex %q: MaskMarkers = %q, want hash form", s, got)
				}
			}
		}
	}
	// Odd nibble offset: a glued hex char before the
	// echo must not defeat masking.
	echo := hex.EncodeToString([]byte(encodedEchoMarker))
	if got := MaskMarkers("a" + echo); got != encodedEchoWant() {
		t.Errorf("odd-offset hex: MaskMarkers = %q, want %q", got, encodedEchoWant())
	}
	// Percent/entity spellings of the hex echo.
	if got := MaskMarkers(percentEncode(echo)); got != encodedEchoWant() {
		t.Errorf("percent hex echo: MaskMarkers = %q, want %q", got, encodedEchoWant())
	}
	if got := MaskMarkers(entityEncode(echo)); got != encodedEchoWant() {
		t.Errorf("entity hex echo: MaskMarkers = %q, want %q", got, encodedEchoWant())
	}
}

func TestEncodedEchoPrivateControls(t *testing.T) {
	benign := []string{
		// Non-marker base64, every alignment shape.
		base64.StdEncoding.EncodeToString([]byte("hello world, this is a long benign field value!!")),
		base64.StdEncoding.EncodeToString([]byte("ab" + "hello world, this is a long benign field value")),
		base64.StdEncoding.EncodeToString([]byte("b0la-canary-nothexnothexnothexnothex12")),
		base64.StdEncoding.EncodeToString([]byte("b0la-canary-0123456789abcdef")), // short body
		base64.URLEncoding.EncodeToString([]byte(strings.Repeat("benign-", 12))),
		hex.EncodeToString([]byte("hello world, benign hex field value here")),
		// The hash form itself, plain and encoded, is
		// the allowed report form and stays readable.
		encodedEchoWant(),
		base64.StdEncoding.EncodeToString([]byte(encodedEchoWant())),
		hex.EncodeToString([]byte(encodedEchoWant())),
		percentEncode(base64.StdEncoding.EncodeToString([]byte("benign percent encoded echo value here"))),
		"ordinary text with no marker at all",
	}
	for _, s := range benign {
		if got := MaskMarkers(s); got != s {
			t.Errorf("benign %q mangled to %q", s, got)
		}
	}
}

func percentEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteString("%")
		b.WriteString(strings.ToUpper(hex.EncodeToString([]byte{s[i]})))
	}
	return b.String()
}

func entityEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteString("&#")
		b.WriteString(itoa(int(s[i])))
		b.WriteString(";")
	}
	return b.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func fullwidth(s string) string {
	var b strings.Builder
	for _, r := range s {
		if '!' <= r && r <= '~' {
			b.WriteRune(r - '!' + '！')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unicodeEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteString("\\u00")
		b.WriteString(hex.EncodeToString([]byte{s[i]}))
	}
	return b.String()
}

func TestMaskMarkersIntroducerGluedLiteral(t *testing.T) {
	// An encoding introducer directly before a literal
	// marker must not hide it: "%b0" percent-decodes as
	// one unit in the view, but the raw marker is in the
	// text (lane BJ fuzz seed).
	for _, s := range []string{
		"field=%" + encodedEchoMarker + "0 end",
		`field=\` + encodedEchoMarker + " end",
		"field=&" + encodedEchoMarker + " end",
	} {
		got := MaskMarkers(s)
		if !strings.Contains(got, encodedEchoWant()) ||
			strings.Contains(strings.ToLower(got), encodedEchoMarker) {
			t.Errorf("MaskMarkers(%q) = %q, want hash form, no raw marker", s, got)
		}
	}
}
