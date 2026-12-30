package models

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Marker hash-only rendering (wave 19C, 2026-12-22).
//
// OwnedObject and Finding carry the raw canary marker in
// CanaryMarker: the oracle needs it to confirm a leak, so
// storage is unchanged. But a marker is proof material —
// anyone who learns it can plant or recognise the owner's
// private object — so no rendering of either struct may
// carry it. Default struct formatting (%v/%+v/%#v) and
// default JSON both exported the raw marker before this
// wave, including nested in a slice, map or outer struct.
// String/GoString/MarshalJSON/LogValue below render the
// marker only as its SHA-256 hash (marker_sha256), the
// same contract canary.Canary already had; models cannot
// import canary (canary imports models), so the hash and
// the field scrubbing live here.
//
// The other fields are scrubbed too: a hand-built struct
// that smuggles the marker into ObjectID, Title, Endpoint
// or a label is still safe to print or serialise. The
// scrub recognises the struct's own marker verbatim (any
// ASCII case), its hex body alone, and any canonical
// b0la-canary-<32 hex> marker in the spellings a
// transforming app or log pipeline plausibly produces:
// any case, punctuation/whitespace/format-character
// separators between the parts or grouped hex digits,
// percent-encoding (repeated, and percent-encoded UTF-8),
// HTML entities (including cross-encoded &#37;2d and
// &bsol;u002d), JSON/JS escapes, fullwidth, confusable,
// mathematical, circled and small-cap letterforms, and
// combining marks. Every spelling masks to the same
// "canary-sha256:<hash>" form, binding to the canonical
// lowercase marker. Benign text — the word canary, a
// 31-hex near-miss, the hash form itself — stays readable.
//
// MarshalJSON is one-way by design, like canary.Canary:
// the raw marker is never serialised, so there is no
// matching UnmarshalJSON that could restore it. An empty
// marker renders no hash at all, never the hash of "".

// markerHash is the only form of a marker allowed in
// reports, logs and evidence: its SHA-256 hash, or empty
// when no marker is planted. A canonical marker spelled
// in another case hashes as the canonical lowercase
// marker, so every spelling binds to one hash.
func markerHash(marker string) string {
	if marker == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(canonicalMarker(marker)))
	return hex.EncodeToString(sum[:])
}

// canonicalMarker lower-cases a marker that is exactly
// the canonical shape (b0la-canary-<32 hex>, any ASCII
// case); any other marker is returned as stored.
func canonicalMarker(marker string) string {
	const prefix = "b0la-canary-"
	if len(marker) != len(prefix)+32 ||
		!equalFoldASCII(marker[:len(prefix)], prefix) {
		return marker
	}
	for _, c := range marker[len(prefix):] {
		if !isHexByte(lowerASCII(byte(c))) || c > 0x7f {
			return marker
		}
	}
	return strings.ToLower(marker)
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// scrubMarkerField returns s with every recoverable
// spelling of a canary marker replaced by its hash form.
// marker is the struct's own CanaryMarker (possibly
// empty); canonical markers are scrubbed whether or not
// they are the struct's own.
func scrubMarkerField(s, marker string) string {
	if s == "" {
		return s
	}
	s = maskCanonicalMarkers(s)
	if marker == "" {
		return s
	}
	repl := "canary-sha256:" + markerHash(marker)
	s = replaceFoldASCII(s, marker, repl)
	// Encoded/separator-split spellings of the marker
	// itself (percent-encoded custom marker, grouped
	// hex) are the same proof material (review
	// 2026-12-26).
	s = maskUnitSpelling(s, marker, repl)
	// The hex body alone is the same 128-bit secret
	// without its namespace prefix.
	if canon := canonicalMarker(marker); canon != marker || strings.HasPrefix(canon, "b0la-canary-") {
		if len(canon) == len("b0la-canary-")+32 {
			s = replaceFoldASCII(s, canon[len("b0la-canary-"):], repl)
			s = maskUnitSpelling(s, canon[len("b0la-canary-"):], repl)
		}
	}
	return s
}

// replaceFoldASCII replaces ASCII-case-insensitive
// occurrences of needle. A needle carrying non-ASCII is
// replaced verbatim only: case folding it could mangle
// unrelated text, and the canonical-pattern scrub above
// already covers marker-shaped spellings.
func replaceFoldASCII(s, needle, repl string) string {
	if needle == "" {
		return s
	}
	for i := 0; i < len(needle); i++ {
		if needle[i] >= 0x80 {
			return strings.ReplaceAll(s, needle, repl)
		}
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); {
		if i+len(needle) <= len(s) &&
			equalFoldASCII(s[i:i+len(needle)], needle) {
			b.WriteString(repl)
			i += len(needle)
			changed = true
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	if !changed {
		return s
	}
	return b.String()
}

// maskUnitSpelling masks target spelled with separators
// or encodings between its alphanumeric characters
// (percent/entity/escape/fullwidth forms decode to the
// same unit stream; separator units are skipped). The
// target needs 8+ alphanumeric characters so ordinary
// words are never masked by coincidence.
func maskUnitSpelling(s, target, repl string) string {
	var want []byte
	for i := 0; i < len(target); i++ {
		if c := lowerASCII(target[i]); isAlphanumericByte(c) {
			want = append(want, c)
		}
	}
	if len(want) < 8 {
		return s
	}
	// Pure alphanumeric text can only carry the verbatim
	// spelling, which the caller already replaced.
	spelled := false
	for i := 0; i < len(s); i++ {
		if !isAlphanumericByte(s[i]) {
			spelled = true
			break
		}
	}
	if !spelled {
		return s
	}
	// CSS-escape reading first (wave3): the octal
	// reading can mask a CSS spelling under a wrong span.
	if hasCSSEscape(s) {
		s = maskUnitUnits(s, decodeMarkerUnitsMode(s, true), want, repl)
	}
	return maskUnitUnits(s, decodeMarkerUnits(s), want, repl)
}

// maskUnitUnits is one maskUnitSpelling pass over
// pre-decoded units.
func maskUnitUnits(s string, units []markerUnit, want []byte, repl string) string {
	var out strings.Builder
	last, changed := 0, false
	for i := 0; i < len(units); {
		if units[i].ch == 0 {
			i++
			continue
		}
		j, k := i, 0
		for j < len(units) && k < len(want) {
			if units[j].ch == 0 {
				j++
				continue
			}
			if units[j].ch != want[k] {
				break
			}
			j++
			k++
		}
		if k == len(want) {
			out.WriteString(s[last:units[i].start])
			out.WriteString(repl)
			last = units[j-1].end
			changed = true
			i = j
			continue
		}
		i++
	}
	if !changed {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

// markerUnit is one decoded unit of a field: a lower-case
// ASCII alphanumeric byte, or 0 for a separator (any
// punctuation, whitespace or undecoded character), with
// the byte span of the original spelling it came from.
type markerUnit struct {
	ch         byte
	start, end int
}

// maskCanonicalMarkers replaces every canonical marker
// spelling in s with its hash form, preserving all other
// text byte for byte.
func maskCanonicalMarkers(s string) string {
	// Gate: every spelling carries the letters of
	// "canary" or an encoding introducer (% & \) or a
	// non-ASCII byte (letterforms, format characters).
	// Without one, no spelling can match.
	if !strings.ContainsAny(s, "%&\\") &&
		!containsFoldASCII(s, "canary") {
		return s
	}
	if hasCSSEscape(s) {
		s = maskCanonicalUnits(s, decodeMarkerUnitsMode(s, true))
	}
	return maskCanonicalUnits(s, decodeMarkerUnits(s))
}

// hasCSSEscape reports whether s carries a backslash
// before an alphanumeric byte, the only shape a CSS
// identifier escape can take.
func hasCSSEscape(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '\\' && isAlphanumericByte(s[i+1]) {
			return true
		}
	}
	return false
}

// maskCanonicalUnits is one maskCanonicalMarkers pass
// over pre-decoded units.
func maskCanonicalUnits(s string, units []markerUnit) string {
	var out strings.Builder
	last := 0
	changed := false
	for i := 0; i+4 <= len(units); {
		hexBody, matchEnd, ok := matchCanonicalMarker(units, i)
		if !ok {
			i++
			continue
		}
		out.WriteString(s[last:units[i].start])
		out.WriteString("canary-sha256:" +
			markerHash("b0la-canary-"+hexBody))
		last = units[matchEnd-1].end
		changed = true
		i = matchEnd
	}
	if !changed {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

// containsFoldASCII reports whether s contains needle
// (lower-case ASCII) under ASCII case folding. Any
// non-ASCII byte answers true, so false is a proof of
// absence only for pure-ASCII text.
func containsFoldASCII(s, needle string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	if len(needle) > len(s) {
		return false
	}
	for i := 0; i+len(needle) <= len(s); i++ {
		if equalFoldASCII(s[i:i+len(needle)], needle) {
			return true
		}
	}
	return false
}

// matchCanonicalMarker reports whether units[i:] spells
// a canonical marker: "b0la", optional separators,
// "canary", optional separators, then exactly 32 hex
// digits with optional separator runs between digits.
// It returns the hex body and the unit index just past
// the match.
func matchCanonicalMarker(units []markerUnit, i int) (string, int, bool) {
	matchWord := func(j int, word string) (int, bool) {
		for k := 0; k < len(word); k++ {
			if j+k >= len(units) || units[j+k].ch != word[k] {
				return j, false
			}
		}
		return j + len(word), true
	}
	skipSeparators := func(j int) int {
		for j < len(units) && units[j].ch == 0 {
			j++
		}
		return j
	}
	j, ok := matchWord(i, "b0la")
	if !ok {
		return "", i, false
	}
	j = skipSeparators(j)
	if j, ok = matchWord(j, "canary"); !ok {
		return "", i, false
	}
	j = skipSeparators(j)
	var hexBody [32]byte
	for n := 0; n < len(hexBody); n++ {
		if n > 0 {
			// A separator run between hex digits
			// (grouped hex) still spells the same
			// body, provided a hex digit follows.
			if k := skipSeparators(j); k < len(units) &&
				isHexByte(units[k].ch) {
				j = k
			}
		}
		if j >= len(units) || !isHexByte(units[j].ch) {
			return "", i, false
		}
		hexBody[n] = units[j].ch
		j++
	}
	return string(hexBody[:]), j, true
}

// decodeMarkerUnits decodes s into marker units,
// collapsing the encodings and letterforms a marker
// spelling can hide behind. Invisible format characters
// and combining marks emit no unit, so a marker split by
// them is contiguous in the unit stream and its span
// covers the split characters.
func decodeMarkerUnits(s string) []markerUnit {
	return decodeMarkerUnitsMode(s, false)
}

// decodeMarkerUnitsMode is decodeMarkerUnits with an
// optional CSS-escape reading of backslash escapes
// (wave3 2026-12-30; see decodeEscapeTail).
func decodeMarkerUnitsMode(s string, css bool) []markerUnit {
	units := make([]markerUnit, 0, len(s))
	for i := 0; i < len(s); {
		r, end, ok := decodeMarkerRune(s, i, css)
		if !ok {
			// Invalid UTF-8 byte: a separator unit.
			units = append(units, markerUnit{0, i, i + 1})
			i++
			continue
		}
		if ch, emit := markerUnitByte(r); emit {
			units = append(units, markerUnit{ch, i, end})
		}
		i = end
	}
	return units
}

// markerUnitByte maps a decoded rune to its unit byte:
// lower-case ASCII alphanumeric, 0 for a separator, or
// emit=false for invisible characters that split a
// spelling without naming anything themselves.
func markerUnitByte(r rune) (byte, bool) {
	switch {
	case r < 0x80:
		if ('a' <= r && r <= 'z') || ('0' <= r && r <= '9') {
			return byte(r), true
		}
		if 'A' <= r && r <= 'Z' {
			return byte(r) + 'a' - 'A', true
		}
		return 0, true
	case r >= 0xff01 && r <= 0xff5e: // fullwidth ASCII
		return markerUnitByte(r - 0xfee0)
	case r == 0x3000: // ideographic space
		return 0, true
	case unicode.Is(unicode.Cf, r) ||
		unicode.Is(unicode.Mn, r) ||
		unicode.Is(unicode.Me, r) ||
		(r >= 0xfe00 && r <= 0xfe0f) ||
		(r >= 0xe0100 && r <= 0xe01ef):
		return 0, false
	}
	if mapped, ok := confusableLatin[r]; ok {
		return markerUnitByte(mapped)
	}
	if mapped, ok := markerLetterform(r); ok {
		return mapped, true
	}
	return 0, true
}

// markerLetterform maps mathematical, circled and
// small-cap letterforms to the ASCII letter or digit
// they render as.
func markerLetterform(r rune) (byte, bool) {
	// Circled: Ⓐ-Ⓩ, ⓐ-ⓩ, ⓪, ①-⑨.
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return byte('a' + r - 0x24b6), true
	case r >= 0x24d0 && r <= 0x24e9:
		return byte('a' + r - 0x24d0), true
	case r == 0x24ea:
		return '0', true
	case r >= 0x2460 && r <= 0x2468:
		return byte('1' + r - 0x2460), true
	}
	// Small caps for the letters a marker spelling needs.
	switch r {
	case 0x1d00:
		return 'a', true
	case 0x0299:
		return 'b', true
	case 0x1d04:
		return 'c', true
	case 0x1d05:
		return 'd', true
	case 0x1d07:
		return 'e', true
	case 0xa730:
		return 'f', true
	case 0x029f:
		return 'l', true
	case 0x0274:
		return 'n', true
	case 0x0280:
		return 'r', true
	case 0x028f:
		return 'y', true
	}
	// Mathematical alphanumeric blocks:
	// {capital A, small a, digit 0} start points,
	// -1 when the style has no digits.
	for _, block := range [][3]rune{
		{0x1d400, 0x1d41a, 0x1d7ce}, // bold
		{0x1d434, 0x1d44e, -1},      // italic
		{0x1d468, 0x1d482, -1},      // bold italic
		{0x1d504, 0x1d51e, -1},      // fraktur
		{0x1d538, 0x1d552, 0x1d7d8}, // double-struck
		{0x1d56c, 0x1d586, -1},      // bold fraktur
		{0x1d5a0, 0x1d5ba, 0x1d7e2}, // sans
		{0x1d5d4, 0x1d5ee, 0x1d7ec}, // sans bold
		{0x1d608, 0x1d622, -1},      // sans italic
		{0x1d63c, 0x1d656, -1},      // sans bold italic
		{0x1d670, 0x1d68a, 0x1d7f6}, // monospace
	} {
		switch {
		case r >= block[0] && r < block[0]+26:
			return byte('a' + r - block[0]), true
		case r >= block[1] && r < block[1]+26:
			return byte('a' + r - block[1]), true
		case block[2] >= 0 && r >= block[2] && r < block[2]+10:
			return byte('0' + r - block[2]), true
		}
	}
	return 0, false
}

// decodeMarkerRune decodes one rune at s[i:], collapsing
// percent-encoding, HTML entities and backslash escapes
// (including cross-encoded units: &#37;2d is a
// percent-encoded hyphen, &bsol;u002d a JS escape). It
// returns the rune and the offset just past its original
// spelling.
func decodeMarkerRune(s string, i int, css bool) (rune, int, bool) {
	switch s[i] {
	case '%':
		if r, end, ok := decodePercent(s, i); ok {
			return r, end, true
		}
	case '&':
		if r, end, ok := decodeEntity(s, i); ok {
			// Cross-encoded: the entity named the
			// introducer of a further encoding.
			if r == '%' {
				if r2, end2, ok := decodePercentTail(s, end); ok {
					return r2, end2, true
				}
			}
			if r == '\\' {
				if r2, end2, ok := decodeEscapeTail(s, end, css); ok {
					return r2, end2, true
				}
			}
			return r, end, true
		}
	case '\\':
		if r, end, ok := decodeEscape(s, i, css); ok {
			return r, end, true
		}
	}
	r, size := utf8.DecodeRuneInString(s[i:])
	if r == utf8.RuneError && size <= 1 {
		return 0, i, false
	}
	return r, i + size, true
}

func hexPair(s string, i int) (byte, bool) {
	if i+2 > len(s) {
		return 0, false
	}
	hi, ok1 := hexValue(s[i])
	lo, ok2 := hexValue(s[i+1])
	if !ok1 || !ok2 {
		return 0, false
	}
	return hi<<4 | lo, true
}

func hexValue(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// decodePercent decodes a %XX escape at s[i:], following
// repeated encoding (%252d is a hyphen to a reader that
// decodes twice) and percent-encoded UTF-8.
func decodePercent(s string, i int) (rune, int, bool) {
	if i >= len(s) || s[i] != '%' {
		return 0, i, false
	}
	return decodePercentTail(s, i+1)
}

// decodePercentTail decodes the XX of a percent escape
// whose '%' has already been consumed (possibly as an
// entity), at s[i:].
func decodePercentTail(s string, i int) (rune, int, bool) {
	b, ok := hexPair(s, i)
	if !ok {
		return 0, i, false
	}
	end := i + 2
	// Repeated encoding: %25 2d, %25 25 2d, …
	for b == '%' {
		next, ok := hexPair(s, end)
		if !ok {
			break
		}
		b, end = next, end+2
	}
	if b < 0x80 {
		return rune(b), end, true
	}
	// Percent-encoded UTF-8: gather the continuation
	// bytes from following %XX escapes.
	buf := []byte{b}
	for len(buf) < 4 && end < len(s) && s[end] == '%' {
		next, ok := hexPair(s, end+1)
		if !ok || next < 0x80 {
			break
		}
		buf = append(buf, next)
		end += 3
		if utf8.Valid(buf) {
			break
		}
	}
	if r, size := utf8.DecodeRune(buf); r != utf8.RuneError && size == len(buf) {
		return r, end, true
	}
	// Not valid UTF-8: the lead byte alone is a
	// separator; leave the rest to decode on its own.
	return rune(b), i + 2, true
}

// namedEntities are the HTML entities that can spell a
// marker separator or introducer.
var namedEntities = map[string]rune{
	"hyphen": '-', "sol": '/', "bsol": '\\', "colon": ':',
	"semi": ';', "comma": ',', "period": '.', "equals": '=',
	"plus": '+', "tilde": '~', "num": '#', "commat": '@',
	"lpar": '(', "rpar": ')', "lowbar": '_', "verbar": '|',
	"excl": '!', "quest": '?', "dollar": '$', "percnt": '%',
	"ast": '*', "grave": '`', "lcub": '{', "rcub": '}',
	"lsqb": '[', "rsqb": ']', "amp": '&', "lt": '<',
	"gt": '>', "quot": '"', "apos": '\'', "nbsp": 0xa0,
	"Tab": '\t', "NewLine": '\n',
}

// decodeEntity decodes an HTML entity at s[i:]:
// &#NN;, &#xNN; or a named separator entity.
func decodeEntity(s string, i int) (rune, int, bool) {
	rest := s[i:]
	if strings.HasPrefix(rest, "&#") {
		j := i + 2
		base := 10
		if j < len(s) && (s[j] == 'x' || s[j] == 'X') {
			base = 16
			j++
		}
		start := j
		value := 0
		for j < len(s) {
			d, ok := hexValue(s[j])
			if !ok || (base == 10 && d > 9) {
				break
			}
			value = value*base + int(d)
			if value > 0x10ffff {
				return 0, i, false
			}
			j++
		}
		if j == start {
			return 0, i, false
		}
		if j < len(s) && s[j] == ';' {
			j++
		}
		return rune(value), j, true
	}
	semi := strings.IndexByte(rest, ';')
	if semi < 2 || semi > 10 {
		return 0, i, false
	}
	if r, ok := namedEntities[rest[1:semi]]; ok {
		return r, i + semi + 1, true
	}
	return 0, i, false
}

// decodeEscape decodes a backslash escape at s[i:]:
// \uXXXX, \xXX, \ooo, \n-style, or an escaped literal.
func decodeEscape(s string, i int, css bool) (rune, int, bool) {
	if i >= len(s) || s[i] != '\\' {
		return 0, i, false
	}
	return decodeEscapeTail(s, i+1, css)
}

// decodeEscapeTail decodes the body of a backslash
// escape whose '\' has already been consumed (possibly
// as an entity), at s[i:]. In css mode it decodes a CSS
// identifier escape instead (wave3 2026-12-30): 1-6 hex
// digits naming a code point (\62 = 'b', \000062 = 'b')
// plus one optional whitespace terminator, or an escaped
// literal letter (\n = 'n'). The CSS and octal readings
// of \62-style spellings conflict, so CSS runs as a
// separate pass, never replacing the octal reading.
func decodeEscapeTail(s string, i int, css bool) (rune, int, bool) {
	if i >= len(s) {
		return 0, i, false
	}
	if css {
		if _, ok := hexValue(s[i]); ok {
			value, end := 0, i
			for end < len(s) && end < i+6 {
				d, ok := hexValue(s[end])
				if !ok {
					break
				}
				value = value<<4 | int(d)
				end++
			}
			if end < len(s) {
				switch s[end] {
				case ' ', '\t', '\n', '\f':
					end++
				case '\r':
					end++
					if end < len(s) && s[end] == '\n' {
						end++
					}
				}
			}
			if value == 0 || value > 0x10ffff ||
				(value >= 0xd800 && value <= 0xdfff) {
				value = 0xfffd
			}
			return rune(value), end, true
		}
		if s[i] < 0x80 && isAlphanumericByte(s[i]) {
			return rune(s[i]), i + 1, true
		}
	}
	switch c := s[i]; {
	case c == 'u' || c == 'U':
		n := 4
		if c == 'U' {
			n = 8
		}
		if i+1+n > len(s) {
			return 0, i, false
		}
		value := 0
		for k := 0; k < n; k++ {
			d, ok := hexValue(s[i+1+k])
			if !ok {
				return 0, i, false
			}
			value = value<<4 | int(d)
		}
		if value > 0x10ffff {
			return 0, i, false
		}
		return rune(value), i + 1 + n, true
	case c == 'x':
		if b, ok := hexPair(s, i+1); ok {
			return rune(b), i + 3, true
		}
		return 0, i, false
	case '0' <= c && c <= '7':
		value, j := 0, i
		for j < len(s) && j < i+3 && '0' <= s[j] && s[j] <= '7' {
			value = value*8 + int(s[j]-'0')
			j++
		}
		return rune(value), j, true
	case c == 'n':
		return '\n', i + 1, true
	case c == 't':
		return '\t', i + 1, true
	case c == 'r':
		return '\r', i + 1, true
	case c == 'f':
		return '\f', i + 1, true
	case c == 'v':
		return '\v', i + 1, true
	case c == 'b':
		return '\b', i + 1, true
	case c == 'a':
		return '\a', i + 1, true
	case c == 'e':
		return 0x1b, i + 1, true
	case c < 0x80 && !isAlphanumericByte(c):
		// Escaped literal punctuation: \- \/ \\ \_ …
		return rune(c), i + 1, true
	}
	return 0, i, false
}

func isAlphanumericByte(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
		('0' <= c && c <= '9')
}

// String renders the object hash-only, so logging or
// formatting one (%v/%+v/%s/%q, slog) can never leak the
// raw marker. Binding fields are scrubbed and quoted, so
// a smuggled marker or field syntax cannot forge a
// second field or a log line.
func (o OwnedObject) String() string {
	return "OwnedObject{ObjectID:" +
		strconv.Quote(foldControls(scrubObjectID(scrubMarkerField(o.ObjectID, o.CanaryMarker)))) +
		", OwnerLabel:" +
		strconv.Quote(foldControls(scrubTokenShapes(scrubMarkerField(o.OwnerLabel, o.CanaryMarker)))) +
		", SourceEndpoint:" +
		strconv.Quote(foldControls(safeEndpointField(o.SourceEndpoint, o.CanaryMarker))) +
		", MarkerHash:" + strconv.Quote(markerHash(o.CanaryMarker)) + "}"
}

// GoString keeps %#v formatting hash-only too.
func (o OwnedObject) GoString() string { return o.String() }

// MarshalJSON exports the object hash-only, even nested
// in a struct, slice or map handed to a JSON encoder.
// One-way by design: the raw marker is never serialised.
func (o OwnedObject) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ObjectID       string `json:"object_id"`
		OwnerLabel     string `json:"owner_label"`
		SourceEndpoint string `json:"source_endpoint"`
		MarkerSHA256   string `json:"marker_sha256,omitempty"`
	}{
		ObjectID:       scrubObjectID(scrubMarkerField(o.ObjectID, o.CanaryMarker)),
		OwnerLabel:     scrubTokenShapes(scrubMarkerField(o.OwnerLabel, o.CanaryMarker)),
		SourceEndpoint: safeEndpointField(o.SourceEndpoint, o.CanaryMarker),
		MarkerSHA256:   markerHash(o.CanaryMarker),
	})
}

// MarshalText renders the object in its hash-only
// String form, so use as a JSON/YAML map key or scalar
// is hash-only too.
func (o OwnedObject) MarshalText() ([]byte, error) {
	return []byte(o.String()), nil
}

// LogValue is the structured-logging form: hash-only,
// with binding fields scrubbed.
func (o OwnedObject) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("object_id", scrubObjectID(scrubMarkerField(o.ObjectID, o.CanaryMarker))),
		slog.String("owner_label", scrubTokenShapes(scrubMarkerField(o.OwnerLabel, o.CanaryMarker))),
		slog.String("source_endpoint", safeEndpointField(o.SourceEndpoint, o.CanaryMarker)),
		slog.String("marker_sha256", markerHash(o.CanaryMarker)),
	)
}

// String renders the finding hash-only: the title,
// labels and endpoint are scrubbed and quoted, and the
// marker appears only as its SHA-256 hash.
func (f Finding) String() string {
	return "Finding{Title:" +
		strconv.Quote(foldControls(scrubTokenShapes(scrubMarkerField(f.Title, f.CanaryMarker)))) +
		", OwnerLabel:" +
		strconv.Quote(foldControls(scrubTokenShapes(scrubMarkerField(f.OwnerLabel, f.CanaryMarker)))) +
		", AccessedAs:" +
		strconv.Quote(foldControls(scrubTokenShapes(scrubMarkerField(f.AccessedAs, f.CanaryMarker)))) +
		", Endpoint:" +
		strconv.Quote(foldControls(safeEndpointField(f.Endpoint, f.CanaryMarker))) +
		", MarkerHash:" + strconv.Quote(markerHash(f.CanaryMarker)) +
		", Reproductions:" + strconv.Itoa(f.Reproductions) + "}"
}

// GoString keeps %#v formatting hash-only too.
func (f Finding) GoString() string { return f.String() }

// MarshalJSON exports the finding hash-only, even nested
// in a struct, slice or map handed to a JSON encoder.
// One-way by design: the raw marker is never serialised.
func (f Finding) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Title         string `json:"title"`
		OwnerLabel    string `json:"owner_label"`
		AccessedAs    string `json:"accessed_as"`
		Endpoint      string `json:"endpoint"`
		MarkerSHA256  string `json:"marker_sha256,omitempty"`
		Reproductions int    `json:"reproductions"`
	}{
		Title:         scrubTokenShapes(scrubMarkerField(f.Title, f.CanaryMarker)),
		OwnerLabel:    scrubTokenShapes(scrubMarkerField(f.OwnerLabel, f.CanaryMarker)),
		AccessedAs:    scrubTokenShapes(scrubMarkerField(f.AccessedAs, f.CanaryMarker)),
		Endpoint:      safeEndpointField(f.Endpoint, f.CanaryMarker),
		MarkerSHA256:  markerHash(f.CanaryMarker),
		Reproductions: f.Reproductions,
	})
}

// MarshalText renders the finding in its hash-only
// String form, so use as a JSON/YAML map key or scalar
// is hash-only too.
func (f Finding) MarshalText() ([]byte, error) {
	return []byte(f.String()), nil
}

// LogValue is the structured-logging form: hash-only,
// with title, labels and endpoint scrubbed.
func (f Finding) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("title", scrubTokenShapes(scrubMarkerField(f.Title, f.CanaryMarker))),
		slog.String("owner_label", scrubTokenShapes(scrubMarkerField(f.OwnerLabel, f.CanaryMarker))),
		slog.String("accessed_as", scrubTokenShapes(scrubMarkerField(f.AccessedAs, f.CanaryMarker))),
		slog.String("endpoint", safeEndpointField(f.Endpoint, f.CanaryMarker)),
		slog.String("marker_sha256", markerHash(f.CanaryMarker)),
		slog.Int("reproductions", f.Reproductions),
	)
}

// scrubObjectID masks credential material smuggled as
// an object id — a JWT, a password= pair, an email —
// while ordinary ids (numeric, UUID, bare hex, a
// canary hash form) stay printable (review
// 2026-12-28: ObjectID was marker-scrubbed only, so a
// token grabbed as an id printed verbatim; the full
// token-shape scrub would mangle benign hex ids).
func scrubObjectID(s string) string {
	s = scrubCredentialPhrases(s)
	var b strings.Builder
	for i := 0; i < len(s); {
		if !tokenRunByte(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && tokenRunByte(s[j]) {
			j++
		}
		run := s[i:j]
		if isCanaryHashRun(run) ||
			strings.Contains(run, "/canary-sha256:") &&
				isCanaryHashRun(run[strings.LastIndex(run, "/")+1:]) {
			b.WriteString(run)
		} else if credentialGluedSegment(run) || jwtShaped(run) ||
			emailShaped(run) {
			b.WriteString("<redacted>")
		} else {
			b.WriteString(run)
		}
		i = j
	}
	return b.String()
}

// jwtShaped reports a three-segment dotted token.
func jwtShaped(run string) bool {
	parts := strings.Split(run, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if len(part) < 4 {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// emailShaped reports a bare user@host.tld run: an
// email address is identity material, not an object id
// worth printing.
func emailShaped(run string) bool {
	at := strings.Index(run, "@")
	return at > 0 && strings.Contains(run[at:], ".")
}
