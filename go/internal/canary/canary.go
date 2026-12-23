// Package canary is the Week 3 canary system: unique,
// unguessable markers planted in objects owned by one
// identity, so the oracle can prove — deterministically,
// with no similarity heuristic — that another identity
// received the owner's private object content.
//
// A canary marker is 128 bits of crypto/rand entropy,
// rendered as "b0la-canary-<32 hex>". The marker lives
// only inside the owner's private object (a note body, a
// profile field, an order comment — wherever the app lets
// the owner store text). It is never placed in a URL, and
// reports/logs carry only its SHA-256 hash (the
// proofcontract canary binding), never the raw marker.
//
// This package owns the marker lifecycle contract:
// minting, registration against an owned object, lookup
// for the oracle, and cleanup bookkeeping. Actually
// creating the object on a target is the planter's job
// (a later Week 3 step, app-specific); registration here
// is what makes a planted object oracle-visible.
package canary

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// MarkerPrefix namespaces every canary marker so a match
// in a response body is unambiguous.
const MarkerPrefix = "b0la-canary-"

// MarkerEntropyBytes is the marker entropy: 128 bits.
// Guessing or colliding with another identity's marker
// is not a practical false-positive path.
const MarkerEntropyBytes = 16

// ErrInvalidMarker is returned when a string is not a
// well-formed canary marker.
var ErrInvalidMarker = errors.New("not a well-formed canary marker")

// Mint creates a fresh unguessable canary marker.
func Mint() (string, error) {
	buf := make([]byte, MarkerEntropyBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("mint canary marker: %w", err)
	}
	return MarkerPrefix + hex.EncodeToString(buf), nil
}

// Valid reports whether s is a well-formed canary marker:
// the prefix plus exactly 32 lowercase hex characters.
func Valid(s string) bool {
	if !strings.HasPrefix(s, MarkerPrefix) {
		return false
	}
	rest := s[len(MarkerPrefix):]
	if len(rest) != MarkerEntropyBytes*2 {
		return false
	}
	for _, c := range rest {
		if !(('0' <= c && c <= '9') || ('a' <= c && c <= 'f')) {
			return false
		}
	}
	return true
}

// Hash returns the SHA-256 of a marker, hex-encoded. This
// is the only form of a marker allowed in reports, logs
// and evidence packs.
func Hash(marker string) string {
	sum := sha256.Sum256([]byte(marker))
	return hex.EncodeToString(sum[:])
}

// Marker spellings a transforming app plausibly echoes
// back (wave 14B, extending waves 9A/2B): any case,
// percent-encoding (singly or repeatedly: %2d, %252d,
// %25252d, including percent-encoded UTF-8), HTML entities
// (&#45;, &#x2d;, &amp;#45;, &hyphen;), JSON/JS escapes
// (\u002d, \x2d, \055, literal \n), cross-encoded units
// (&#37;2d), fullwidth/mathematical/circled/small-cap
// letterforms, homoglyph letters, zero-width/format and
// combining characters splitting the marker, and any
// punctuation or whitespace separators (or none) between
// the parts and optionally, in runs, between hex digits.
// Each spelling still names the same 128-bit marker, so
// masking it is exact, not a heuristic. Valid/FindMarkers
// stay strict:
// registration and oracle confirmation only ever accept the
// canonical lowercase spelling (wave 2B split).
//
// decodeMarkerView builds the normalised view those
// spellings collapse to: one byte per decoded unit
// (lower-cased ASCII, 0 for anything else), optionally with
// the original byte span of each unit so a match in the
// view maps back to the exact original spelling. Invisible
// format characters emit no unit, so a zero-width-split
// marker is contiguous in the view and its span covers the
// split characters. Invalid UTF-8 bytes emit a placeholder
// unit each; the view never indexes the original by a
// transformed copy's offsets.
func decodeMarkerView(s string, withSpans bool) (view []byte, starts, ends []int) {
	view = make([]byte, 0, len(s))
	if withSpans {
		starts = make([]int, 0, len(s))
		ends = make([]int, 0, len(s))
	}
	emit := func(r rune, start, end int) {
		if invisibleMarkerRune(r) {
			return
		}
		if unicode.IsSpace(r) {
			// Every whitespace spelling (newline/CRLF log
			// wrap, NBSP, em/ideographic space, …) is the
			// same separator in the view (wave 14B).
			r = ' '
		}
		r = foldMarkerRune(r)
		b := byte(0)
		if r < 0x80 {
			b = byte(r)
			if 'A' <= b && b <= 'Z' {
				b += 'a' - 'A'
			}
		}
		view = append(view, b)
		if withSpans {
			starts = append(starts, start)
			ends = append(ends, end)
		}
	}
	for i := 0; i < len(s); {
		var r rune
		var end int
		var ok bool
		switch s[i] {
		case '%':
			r, end, ok = decodePercentUnit(s, i)
		case '&':
			r, end, ok = decodeEntityUnit(s, i)
		case '\\':
			r, end, ok = decodeEscapeUnit(s, i)
		}
		if ok {
			// A decoded '%', '&' or '\\' can itself start
			// the next encoding layer over the following
			// original text (&#37;2d, &bsol;u002d, %26#45;):
			// chain a bounded number of cross-encoded
			// units so the view is what a decoding reader
			// sees (wave 14B).
			r, end = chainDecodedUnit(r, s, end)
			emit(r, i, end)
			i = end
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		emit(r, i, i+size)
		i += size
	}
	return view, starts, ends
}

// chainDecodedUnit re-decodes a unit that decoded to an
// encoding introducer ('%', '&', '\\') against the text
// that follows it, a bounded number of layers. Each layer
// must consume original bytes, so it always terminates.
func chainDecodedUnit(r rune, s string, end int) (rune, int) {
	for layer := 0; layer < 4; layer++ {
		var decode func(string, int) (rune, int, bool)
		switch r {
		case '%':
			decode = decodePercentUnit
		case '&':
			decode = decodeEntityUnit
		case '\\':
			decode = decodeEscapeUnit
		default:
			return r, end
		}
		// Parse as if the introducer were still present in
		// the original; synthetic offsets shift by one.
		r2, end2, ok := decode(string(r)+s[end:], 0)
		if !ok || end2 <= 1 {
			return r, end
		}
		r, end = r2, end+end2-1
	}
	return r, end
}

// invisibleMarkerRune reports format/invisible runes that
// can split a marker without changing how it reads.
// Combining marks (Mn/Me) count too: "b" + combining acute
// still reads as the marker's b (wave 14B).
func invisibleMarkerRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) ||
		unicode.Is(unicode.Me, r) || invisibleLabelRune(r)
}

// foldMarkerRune folds fullwidth ASCII, mathematical,
// circled/parenthesised and small-cap letterforms, and
// Cyrillic/Greek homoglyphs to their Latin twins
// (wave 14B extends the wave 9A homoglyph fold).
func foldMarkerRune(r rune) rune {
	if '！' <= r && r <= '～' {
		return r - '！' + '!'
	}
	// Mathematical alphanumeric blocks: contiguous
	// capital, small and (for some styles) digit runs.
	for _, block := range []struct{ cap, digit rune }{
		{0x1d400, 0x1d7ce}, // bold
		{0x1d434, 0},       // italic
		{0x1d468, 0},       // bold italic
		{0x1d5a0, 0x1d7e2}, // sans
		{0x1d5d4, 0x1d7ec}, // sans bold
		{0x1d608, 0},       // sans italic
		{0x1d63c, 0},       // sans bold italic
		{0x1d670, 0x1d7f6}, // monospace
		{0, 0x1d7d8},       // double-struck digits
	} {
		if block.cap != 0 {
			if block.cap <= r && r < block.cap+26 {
				return 'A' + r - block.cap
			}
			if block.cap+26 <= r && r < block.cap+52 {
				return 'a' + r - block.cap - 26
			}
		}
		if block.digit != 0 && block.digit <= r && r < block.digit+10 {
			return '0' + r - block.digit
		}
	}
	switch {
	case 0x24b6 <= r && r <= 0x24cf: // circled capitals
		return 'A' + r - 0x24b6
	case 0x24d0 <= r && r <= 0x24e9: // circled small
		return 'a' + r - 0x24d0
	case 0x249c <= r && r <= 0x24b5: // parenthesised small
		return 'a' + r - 0x249c
	case 0x2460 <= r && r <= 0x2468: // circled digits 1-9
		return '1' + r - 0x2460
	case r == 0x24ea: // circled zero
		return '0'
	}
	if folded, ok := smallCapFold[r]; ok {
		return folded
	}
	if folded, ok := confusableFold[r]; ok {
		return folded
	}
	return r
}

// smallCapFold maps small-cap letterforms to the letter
// they render as (the alphabet has no small-cap q/x).
var smallCapFold = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e',
	'ꜰ': 'f', 'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j',
	'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o',
	'ᴘ': 'p', 'ʀ': 'r', 'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u',
	'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
}

// confusableFold maps lookalike letters to the Latin letter
// they are visually identical to.
var confusableFold = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y',
	'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
	'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I',
	'Ј': 'J', 'Ѕ': 'S', 'Һ': 'H',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o',
	'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K',
	'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X',
	'Ζ': 'Z',
}

func hexDigit(c byte) (byte, bool) {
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

// decodePercentUnit decodes one percent-encoded unit at
// s[i]=='%', peeling repeated encoding of the '%' itself
// (%2d, %252d and %25252d all decode to '-'). A run of
// percent-encoded bytes forming one UTF-8 rune decodes to
// that rune, so percent-encoded fullwidth/homoglyph text
// (%ef%bd%82 is ｂ) folds like the literal spelling
// (wave 14B).
func decodePercentUnit(s string, i int) (rune, int, bool) {
	if i+2 >= len(s) {
		return 0, i, false
	}
	hi, ok1 := hexDigit(s[i+1])
	lo, ok2 := hexDigit(s[i+2])
	if !ok1 || !ok2 {
		return 0, i, false
	}
	v := hi<<4 | lo
	end := i + 3
	for v == '%' && end+1 < len(s) {
		hi, ok1 = hexDigit(s[end])
		lo, ok2 = hexDigit(s[end+1])
		if !ok1 || !ok2 {
			break
		}
		v = hi<<4 | lo
		end += 2
	}
	if v >= 0x80 {
		firstEnd := end
		raw := []byte{v}
		for len(raw) < utf8.UTFMax && end+2 < len(s) && s[end] == '%' {
			hi, ok1 = hexDigit(s[end+1])
			lo, ok2 = hexDigit(s[end+2])
			if !ok1 || !ok2 {
				break
			}
			raw = append(raw, hi<<4|lo)
			if r, size := utf8.DecodeRune(raw); r != utf8.RuneError && size == len(raw) {
				return r, end + 3, true
			}
			end += 3
		}
		// Not a valid UTF-8 sequence: fall through with the
		// first byte as a placeholder unit, as before. The
		// scan above only advanced the local end; restore
		// it so following units are not swallowed.
		end = firstEnd
	}
	return rune(v), end, true
}

// namedMarkerEntities are the HTML named entities that
// spell a marker separator or encoding introducer
// (wave 14B); letter entities are numeric-only in HTML,
// so this bounded set covers the named spellings.
var namedMarkerEntities = map[string]rune{
	"hyphen": '-', "dash": '-', "sol": '/', "bsol": '\\',
	"colon": ':', "semi": ';', "comma": ',', "period": '.',
	"lowbar": '_', "nbsp": '\u00a0', "tab": '\t',
	"newline": '\n', "lpar": '(', "rpar": ')',
	"lsqb": '[', "rsqb": ']', "lcub": '{', "rcub": '}',
	"quot": '"', "apos": '\'', "grave": '`', "ast": '*',
	"plus": '+', "equals": '=', "tilde": '~', "num": '#',
	"commat": '@', "excl": '!', "dollar": '$',
	"percnt": '%', "quest": '?', "verbar": '|', "amp": '&',
	"lt": '<', "gt": '>',
}

// decodeEntityUnit decodes one HTML entity unit at
// s[i]=='&': numeric (&#45;, &#x2d;, semicolon optional),
// named (&hyphen;, &nbsp;, semicolon required), or &amp;,
// peeling repeated &amp; escaping (&amp;#45; and
// &amp;amp;#45; both decode to '-').
func decodeEntityUnit(s string, i int) (rune, int, bool) {
	rest := s[i:]
	for {
		if len(rest) >= 5 && strings.EqualFold(rest[:5], "&amp;") {
			rest = "&" + rest[5:]
			continue
		}
		break
	}
	consumed := len(s[i:]) - len(rest) + 1 // bytes up to and including '&'
	if len(rest) < 3 || rest[1] != '#' {
		if j := strings.IndexByte(rest, ';'); j > 1 && j <= 10 {
			if r, ok := namedMarkerEntities[strings.ToLower(rest[1:j])]; ok {
				return r, i + consumed - 1 + j + 1, true
			}
		}
		if consumed > 1 {
			// A bare &amp; (or repeated) is '&' itself.
			return '&', i + consumed, true
		}
		return 0, i, false
	}
	j := 2
	base := 10
	if j < len(rest) && (rest[j] == 'x' || rest[j] == 'X') {
		base = 16
		j++
	}
	start := j
	v := 0
	for j < len(rest) {
		d, ok := hexDigit(rest[j])
		if !ok || (base == 10 && d > 9) {
			break
		}
		v = v*base + int(d)
		if v > 0x10ffff {
			return 0, i, false
		}
		j++
	}
	if j == start {
		return 0, i, false
	}
	if j < len(rest) && rest[j] == ';' {
		j++
	}
	return rune(v), i + consumed - 1 + j, true
}

// decodeEscapeUnit decodes one JSON/JS escape unit at
// s[i]=='\\': \uXXXX, \u{XX}, \xXX, or an escaped
// punctuation character (\-, \/). An escape decoding to
// '\\' itself chains into a following u/x escape body, so
// the doubly-escaped \\u002d also decodes to '-'.
func decodeEscapeUnit(s string, i int) (rune, int, bool) {
	r, end, ok := decodeEscapeAt(s, i)
	if !ok {
		return 0, i, false
	}
	for r == '\\' && end < len(s) && (s[end] == 'u' || s[end] == 'x') {
		// Parse the escape body as if the backslash were
		// still present.
		r2, end2, ok2 := decodeEscapeBody(s, end)
		if !ok2 {
			break
		}
		r, end = r2, end2
	}
	return r, end, true
}

func decodeEscapeAt(s string, i int) (rune, int, bool) {
	if i+1 >= len(s) {
		return 0, i, false
	}
	if s[i+1] == 'u' || s[i+1] == 'x' {
		return decodeEscapeBody(s, i+1)
	}
	c := s[i+1]
	// Standard whitespace escapes as they appear literally
	// in log lines and JSON dumps (wave 14B).
	switch c {
	case 'n':
		return '\n', i + 2, true
	case 'r':
		return '\r', i + 2, true
	case 't':
		return '\t', i + 2, true
	case 'b':
		return '\b', i + 2, true
	case 'f':
		return '\f', i + 2, true
	case 'v':
		return '\v', i + 2, true
	}
	// JS/shell octal escapes: \055 is '-'.
	if '0' <= c && c <= '7' {
		v, end := 0, i+1
		for end < len(s) && end < i+4 && '0' <= s[end] && s[end] <= '7' {
			v = v*8 + int(s[end]-'0')
			end++
		}
		return rune(v), end, true
	}
	if c < 0x80 && !isAlphanumericByte(c) {
		return rune(c), i + 2, true
	}
	return 0, i, false
}

// decodeEscapeBody parses the uXXXX / u{XX} / xXX body
// starting at s[i] ('u' or 'x').
func decodeEscapeBody(s string, i int) (rune, int, bool) {
	if s[i] == 'x' {
		if i+2 >= len(s) {
			return 0, i, false
		}
		hi, ok1 := hexDigit(s[i+1])
		lo, ok2 := hexDigit(s[i+2])
		if !ok1 || !ok2 {
			return 0, i, false
		}
		return rune(hi<<4 | lo), i + 3, true
	}
	// \uXXXX or \u{XX...}
	if i+1 < len(s) && s[i+1] == '{' {
		v, j := 0, i+2
		for j < len(s) && s[j] != '}' {
			d, ok := hexDigit(s[j])
			if !ok {
				return 0, i, false
			}
			v = v<<4 | int(d)
			if v > 0x10ffff {
				return 0, i, false
			}
			j++
		}
		if j >= len(s) || j == i+2 {
			return 0, i, false
		}
		return rune(v), j + 1, true
	}
	if i+4 >= len(s) {
		return 0, i, false
	}
	v := 0
	for k := 1; k <= 4; k++ {
		d, ok := hexDigit(s[i+k])
		if !ok {
			return 0, i, false
		}
		v = v<<4 | int(d)
	}
	return rune(v), i + 5, true
}

func isAlphanumericByte(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') ||
		('A' <= c && c <= 'Z')
}

// FindMarkers returns every well-formed canary marker
// appearing in body, sorted and deduplicated. The oracle
// uses it to ask "whose canary is in this response?"
// without knowing markers in advance. Confirmation is
// strict — only the exact canonical spelling counts
// (pinned waves 27/54); redaction (MaskMarkers) is the
// fail-closed side and masks every spelling.
func FindMarkers(body string) []string {
	seen := map[string]bool{}
	var out []string
	for i := 0; i+len(MarkerPrefix) <= len(body); {
		j := strings.Index(body[i:], MarkerPrefix)
		if j < 0 {
			break
		}
		start := i + j
		end := start + len(MarkerPrefix) + MarkerEntropyBytes*2
		if end <= len(body) && Valid(body[start:end]) {
			m := body[start:end]
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
		i = start + len(MarkerPrefix)
	}
	sort.Strings(out)
	return out
}

// containsFoldASCII reports whether s contains needle
// (lowercase ASCII) under ASCII case folding. Any
// non-ASCII byte answers true: (?i) fold equivalents
// (ſ~s, K~k) must not slip a gate, so false is a proof
// of absence only for pure-ASCII text.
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
		match := true
		for j := 0; j < len(needle); j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// MaskMarkers replaces every canary marker in s — in any
// spelling decodeMarkerView collapses — with its hash
// form, so traces, recordings and evidence never carry a
// recoverable raw marker. The hash binds to the canonical
// marker, so every spelling masks identically. A
// marker-shaped prefix with a non-hex body is not a marker
// and stays readable.
func MaskMarkers(s string) string {
	// Gate: every marker spelling contains "canary" in
	// some case, a '%', '&' or '\\' (encoded characters),
	// or a non-ASCII byte (fullwidth/homoglyph/zero-width
	// spellings; containsFoldASCII answers true for any
	// non-ASCII). Without one, no spelling can match. This
	// runs per scrubbed string in report rendering, where
	// markers are the rare case.
	if !strings.ContainsAny(s, "%&\\") && !containsFoldASCII(s, "canary") {
		return s
	}
	view, _, _ := decodeMarkerView(s, false)
	if !containsBytes(view, []byte("b0la")) {
		return s
	}
	// Marker-shaped text is present; decode again with
	// spans so each match replaces its original spelling.
	view, starts, ends := decodeMarkerView(s, true)
	var out strings.Builder
	last := 0
	changed := false
	for i := 0; i+4 <= len(view); {
		hexBody, matchEnd, ok := matchMarkerView(view, i)
		if !ok {
			i++
			continue
		}
		out.WriteString(s[last:starts[i]])
		out.WriteString("canary-sha256:" + Hash(MarkerPrefix+hexBody))
		last = ends[matchEnd-1]
		changed = true
		i = matchEnd
	}
	if !changed {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

func containsBytes(b, needle []byte) bool {
	for i := 0; i+len(needle) <= len(b); i++ {
		match := true
		for j := range needle {
			if b[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// matchMarkerView reports whether view[i:] starts a marker
// spelling: "b0la", optional separators, "canary", optional
// separators, then exactly 32 hex digits with optional
// separator runs between digits. It returns the hex body
// and the view index just past the match.
func matchMarkerView(view []byte, i int) (string, int, bool) {
	rest := view[i:]
	if len(rest) < 4 || string(rest[:4]) != "b0la" {
		return "", i, false
	}
	j := 4
	for j < len(rest) && isMarkerSeparator(rest[j]) {
		j++
	}
	if j+6 > len(rest) || string(rest[j:j+6]) != "canary" {
		return "", i, false
	}
	j += 6
	for j < len(rest) && isMarkerSeparator(rest[j]) {
		j++
	}
	var hexBody [MarkerEntropyBytes * 2]byte
	for n := 0; n < len(hexBody); n++ {
		if n > 0 {
			// A separator run between hex digits (grouped
			// hex: "01  23", "0123, 4567") still spells
			// the same body, provided a hex digit follows
			// the run (wave 14B).
			k := j
			for k < len(rest) && isMarkerSeparator(rest[k]) {
				k++
			}
			if k < len(rest) && isHexByte(rest[k]) {
				j = k
			}
		}
		if j >= len(rest) || !isHexByte(rest[j]) {
			return "", i, false
		}
		hexBody[n] = rest[j]
		j++
	}
	return string(hexBody[:]), i + j, true
}

// isMarkerSeparator reports whether a view byte can
// separate the marker parts or hex digits: any
// non-alphanumeric byte (punctuation, whitespace, or the
// 0 placeholder for an undecoded non-ASCII unit). The
// exact "b0la" + "canary" + 32-hex shape is what makes a
// match marker material; the separator spelling between
// those parts does not change what it names, and
// containsRawMarker has always stripped every
// non-alphanumeric when judging labels (wave 14B aligns
// masking with that rule).
func isMarkerSeparator(c byte) bool {
	return !isAlphanumericByte(c)
}

func isHexByte(c byte) bool {
	_, ok := hexDigit(c)
	return ok && c <= 'f' // view is lower-cased
}

// Canary is one planted canary object: the marker, the
// identity that owns the object carrying it, and where
// it was planted. ObjectID/SourceEndpoint identify the
// object in the ownership map once the planter created
// it; they may be empty between minting and planting.
type Canary struct {
	Marker         string
	OwnerLabel     string
	ObjectID       string
	SourceEndpoint string
}

// OwnedObject projects the canary into the ownership
// map's registration shape.
func (c Canary) OwnedObject() models.OwnedObject {
	return models.OwnedObject{
		ObjectID:       c.ObjectID,
		OwnerLabel:     c.OwnerLabel,
		SourceEndpoint: c.SourceEndpoint,
		CanaryMarker:   c.Marker,
	}
}

// markerHash is the only form of the marker allowed in
// reports, logs and evidence: its SHA-256 hash, or empty
// when no marker is planted (never the hash of "").
func (c Canary) markerHash() string {
	if c.Marker == "" {
		return ""
	}
	return Hash(c.Marker)
}

// String renders the canary hash-only, so logging or
// formatting one (%v/%+v/%s/%q, slog) can never leak the
// raw marker. Binding fields are masked too: a hand-built
// Canary that smuggles the marker into ObjectID or
// SourceEndpoint is still safe to print (wave 14B).
func (c Canary) String() string {
	return "Canary{MarkerHash:" + strconv.Quote(c.markerHash()) +
		", OwnerLabel:" + strconv.Quote(MaskMarkers(c.OwnerLabel)) +
		", ObjectID:" + strconv.Quote(MaskMarkers(c.ObjectID)) +
		", SourceEndpoint:" + strconv.Quote(MaskMarkers(c.SourceEndpoint)) + "}"
}

// GoString keeps %#v formatting hash-only too.
func (c Canary) GoString() string { return c.String() }

// MarshalJSON exports the canary hash-only, even nested in
// a struct, slice or map handed to a JSON encoder. It is
// one-way by design: the raw marker is never serialised,
// so there is no matching UnmarshalJSON that could
// restore it.
func (c Canary) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		MarkerSHA256   string `json:"marker_sha256,omitempty"`
		OwnerLabel     string `json:"owner_label,omitempty"`
		ObjectID       string `json:"object_id,omitempty"`
		SourceEndpoint string `json:"source_endpoint,omitempty"`
	}{
		MarkerSHA256:   c.markerHash(),
		OwnerLabel:     MaskMarkers(c.OwnerLabel),
		ObjectID:       MaskMarkers(c.ObjectID),
		SourceEndpoint: MaskMarkers(c.SourceEndpoint),
	})
}

// MarshalText renders the canary as its hash form, so use
// as a JSON/YAML map key or scalar is hash-only too.
func (c Canary) MarshalText() ([]byte, error) {
	if c.Marker == "" {
		return []byte{}, nil
	}
	return []byte("canary-sha256:" + c.markerHash()), nil
}

// LogValue is the structured-logging form: hash-only,
// with binding fields masked.
func (c Canary) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("marker_sha256", c.markerHash()),
		slog.String("owner_label", MaskMarkers(c.OwnerLabel)),
		slog.String("object_id", MaskMarkers(c.ObjectID)),
		slog.String("source_endpoint", MaskMarkers(c.SourceEndpoint)),
	)
}

// Registry holds every canary planted in a run, keyed by
// marker. It is the oracle's ground truth for "whose
// marker is this?" and the cleanup list for teardown.
// Safe for concurrent use. The zero value is ready to use.
type Registry struct {
	mu       sync.RWMutex
	byMarker map[string]Canary
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{byMarker: map[string]Canary{}}
}

// Register records a planted canary. The marker must be
// well-formed and the owner named; re-registering the
// same marker for the same owner updates the object
// binding (mint → plant), while the same marker under a
// different owner is an error — a marker has exactly one
// owner, or it proves nothing.
func (r *Registry) Register(c Canary) error {
	_, err := r.register(c)
	return err
}

// register is Register plus whether the marker was already
// present, so MintFor can re-mint on a collision instead
// of merging into (or erroring on) an existing canary.
func (r *Registry) register(c Canary) (existed bool, err error) {
	if !Valid(c.Marker) {
		return false, fmt.Errorf("%w: %q", ErrInvalidMarker, Hash(c.Marker))
	}
	// Normalise the owner label so padding cannot split one
	// owner into two, and refuse control characters, which
	// have no place in an identity label and would inject
	// lines into reports/logs that print it.
	c.OwnerLabel = normalizeOwner(c.OwnerLabel)
	if c.OwnerLabel == "" {
		return false, errors.New("canary owner label is required")
	}
	// Format characters (bidi overrides, zero-width) and
	// line/paragraph separators are refused alongside
	// controls: they make visually identical labels distinct
	// owners and can spoof report/log lines. The binding
	// fields get the same treatment — they are printed in
	// cleanup lists and reports too. Lengths are bounded so
	// a label cannot bloat every error that names it.
	if err := checkLabel("canary owner label", c.OwnerLabel, 256); err != nil {
		return false, err
	}
	if err := checkLabel("canary object id", c.ObjectID, 1024); err != nil {
		return false, err
	}
	if err := checkLabel("canary source endpoint", c.SourceEndpoint, 8192); err != nil {
		return false, err
	}
	// The endpoint and object id are printed in cleanup
	// lists and reports; embedded credentials must never
	// ride along. The errors name no part of the value.
	if err := checkEndpointCredentials("canary source endpoint", c.SourceEndpoint); err != nil {
		return false, err
	}
	if err := checkEndpointCredentials("canary object id", c.ObjectID); err != nil {
		return false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byMarker == nil {
		r.byMarker = map[string]Canary{}
	}
	if prev, ok := r.byMarker[c.Marker]; ok {
		if foldOwnerKey(prev.OwnerLabel) != foldOwnerKey(c.OwnerLabel) {
			return true, fmt.Errorf("canary %s already registered to %q, cannot reassign to %q",
				Hash(c.Marker), prev.OwnerLabel, c.OwnerLabel)
		}
		// Re-registering must not erase the planted object
		// binding: the cleanup list is built from it, and
		// losing it strands the object. Each half is
		// preserved independently, so a partial update
		// (object id only, or endpoint only) keeps the rest.
		if c.ObjectID == "" {
			c.ObjectID = prev.ObjectID
		}
		if c.SourceEndpoint == "" {
			c.SourceEndpoint = prev.SourceEndpoint
		}
	}
	_, existed = r.byMarker[c.Marker]
	r.byMarker[c.Marker] = c
	return existed, nil
}

// MintFor mints a marker for ownerLabel and registers it
// (unplanted: no object binding yet). The caller plants
// the marker into an object the owner creates, then
// re-registers with the object binding.
func (r *Registry) MintFor(ownerLabel string) (Canary, error) {
	// A minted marker that collides with a registered one
	// (128-bit entropy makes this negligible, not
	// impossible) must re-mint, never merge into the
	// existing canary or fail against another owner's.
	for attempt := 0; attempt < 8; attempt++ {
		marker, err := Mint()
		if err != nil {
			return Canary{}, err
		}
		c := Canary{Marker: marker, OwnerLabel: normalizeOwner(ownerLabel)}
		existed, err := r.register(c)
		if existed {
			continue
		}
		if err != nil {
			return Canary{}, err
		}
		return c, nil
	}
	return Canary{}, errors.New("mint canary marker: repeated collision with registered markers")
}

// OwnerOf returns the identity that owns the object
// carrying marker, and whether the marker is registered.
func (r *Registry) OwnerOf(marker string) (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.byMarker[marker]
	return c.OwnerLabel, ok
}

// Lookup returns the full canary record for marker.
func (r *Registry) Lookup(marker string) (Canary, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.byMarker[marker]
	return c, ok
}

// ForOwner returns every canary owned by ownerLabel,
// sorted by marker for determinism.
func (r *Registry) ForOwner(ownerLabel string) []Canary {
	ownerLabel = normalizeOwner(ownerLabel)
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Canary
	for _, c := range r.byMarker {
		if foldOwnerKey(c.OwnerLabel) == foldOwnerKey(ownerLabel) {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Marker < out[j].Marker })
	return out
}

// All returns every registered canary, sorted by marker.
// This is the cleanup list: every planted object the run
// must delete (or report as left behind) at teardown.
func (r *Registry) All() []Canary {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Canary, 0, len(r.byMarker))
	for _, c := range r.byMarker {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Marker < out[j].Marker })
	return out
}

// Remove drops a canary from the registry after its
// object has been cleaned up. Removing an unknown marker
// is a no-op reporting false.
func (r *Registry) Remove(marker string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byMarker[marker]; !ok {
		return false
	}
	delete(r.byMarker, marker)
	return true
}

// Len returns the number of registered canaries.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byMarker)
}

// markerHashes returns the sorted SHA-256 hashes of every
// registered marker: the registry's hash-only identity.
func (r *Registry) markerHashes() []string {
	if r == nil {
		return []string{}
	}
	all := r.All()
	hashes := make([]string, 0, len(all))
	for _, c := range all {
		hashes = append(hashes, Hash(c.Marker))
	}
	sort.Strings(hashes)
	return hashes
}

// String renders the registry hash-only: default struct
// formatting would print the byMarker map keys, i.e.
// every raw marker in the run (wave 14B).
func (r *Registry) String() string {
	hashes := r.markerHashes()
	quoted := make([]string, len(hashes))
	for i, h := range hashes {
		quoted[i] = strconv.Quote(h)
	}
	return fmt.Sprintf("Registry{Len:%d, MarkerHashes:[%s]}",
		len(hashes), strings.Join(quoted, " "))
}

// GoString keeps %#v formatting hash-only too.
func (r *Registry) GoString() string { return r.String() }

// MarshalJSON exports the registry hash-only (count and
// marker hashes), never the raw markers it keys by.
func (r *Registry) MarshalJSON() ([]byte, error) {
	if r == nil {
		return []byte("null"), nil
	}
	hashes := r.markerHashes()
	return json.Marshal(struct {
		Len          int      `json:"len"`
		MarkerHashes []string `json:"marker_hashes"`
	}{Len: len(hashes), MarkerHashes: hashes})
}

// LogValue is the structured-logging form: hash-only.
func (r *Registry) LogValue() slog.Value {
	hashes := r.markerHashes()
	attrs := make([]slog.Attr, 0, len(hashes)+1)
	attrs = append(attrs, slog.Int("len", len(hashes)))
	for _, h := range hashes {
		attrs = append(attrs, slog.String("marker_sha256", h))
	}
	return slog.GroupValue(attrs...)
}

// checkLabel refuses control, format (bidi/zero-width),
// line/paragraph-separator and invisible characters in a
// registry label, and bounds its length in bytes.
func checkLabel(what, value string, maxBytes int) error {
	// Length first: the bound must bite before any scan of an
	// unbounded value (FindMarkers allocates per marker found).
	if len(value) > maxBytes {
		return fmt.Errorf("%s is too long (%d bytes, max %d)", what, len(value), maxBytes)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", what)
	}
	if containsRawMarker(value) {
		// A label carrying the raw marker would leak it into
		// every report, cleanup list and error that prints
		// the label; only the hash may travel. Case, separator,
		// fullwidth and percent-encoded spellings count: each
		// is the marker to any reader who normalises it.
		return fmt.Errorf("%s must not contain a raw canary marker", what)
	}
	for _, ch := range value {
		if unicode.IsControl(ch) || unicode.Is(unicode.Cf, ch) ||
			unicode.Is(unicode.Zl, ch) || unicode.Is(unicode.Zp, ch) ||
			invisibleLabelRune(ch) {
			return fmt.Errorf("%s contains a control, format or invisible character", what)
		}
	}
	return nil
}

// containsRawMarker reports whether value carries a canary
// marker in any readily normalised spelling: any case, any
// separators between the parts or inside the hex body,
// fullwidth characters, or percent-encoding (peeled a bounded
// number of layers). Stripping every non-alphanumeric before
// the search fails closed on marker-shaped text; a label that
// merely names the tool ("b0la-hunt3r") or carries a marker
// hash ("canary-sha256:…") does not match.
func containsRawMarker(value string) bool {
	// The normalised view collapses every spelling
	// MaskMarkers masks (percent/entity/escape/fullwidth/
	// homoglyph/zero-width), so an encoded marker in a
	// label is judged as the marker (wave 9A).
	view, _, _ := decodeMarkerView(value, false)
	var b strings.Builder
	for _, c := range view {
		if ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') {
			b.WriteByte(c)
		}
	}
	stripped := b.String()
	const needle = "b0lacanary"
	for i := 0; ; {
		j := strings.Index(stripped[i:], needle)
		if j < 0 {
			return false
		}
		rest := stripped[i+j+len(needle):]
		if len(rest) >= MarkerEntropyBytes*2 && isHex(rest[:MarkerEntropyBytes*2]) {
			return true
		}
		i += j + len(needle)
	}
}

func isHex(s string) bool {
	for _, c := range s {
		if !(('0' <= c && c <= '9') || ('a' <= c && c <= 'f')) {
			return false
		}
	}
	return true
}

// foldFullwidth folds fullwidth ASCII (ｔｏｋｅｎ, ＠, ／) to
// ASCII so detection sees the spelling a reader would.
func foldFullwidth(s string) string {
	return strings.Map(func(r rune) rune {
		if '！' <= r && r <= '～' {
			return r - '！' + '!'
		}
		return r
	}, s)
}

// invisibleLabelRune reports runes that render invisibly or
// blank without being control/format characters: variation
// selectors, the combining grapheme joiner, and Hangul/Braille
// fillers. Left in, each makes a visually identical twin label
// that is a distinct owner or object in every report.
func invisibleLabelRune(ch rune) bool {
	switch ch {
	case 0x034f, 0x115f, 0x1160, 0x2800, 0x3164, 0xffa0:
		return true
	}
	return (0xfe00 <= ch && ch <= 0xfe0f) || // variation selectors
		(0xe0100 <= ch && ch <= 0xe01ef) // variation selectors supplement
}

// sensitiveEndpointParams are query/fragment parameter names
// whose values are credentials. An endpoint carrying one would
// print the secret into cleanup lists and reports.
var sensitiveEndpointParams = map[string]bool{
	"access_token": true, "refresh_token": true, "id_token": true,
	"token": true, "auth_token": true, "api_token": true,
	"api_key": true, "apikey": true, "api-key": true, "x-api-key": true,
	"key": true, "password": true, "passwd": true, "pwd": true,
	"secret": true, "client_secret": true, "auth": true,
	"authorization": true, "session": true, "session_id": true,
	"sessionid": true, "jsessionid": true, "signature": true,
	"sig": true, "x-amz-signature": true, "x-goog-signature": true,
}

// Colon/JSON-shaped credential text ("password: …",
// {"token":"…"}, "Authorization: Bearer …") carries the
// same secret with no '=' for the parameter scan to see
// (wave 2B). A credential word followed by ':' and a value
// is refused; a host:port colon never has a credential
// word before it.
var (
	endpointColonCredRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_-])["']?[a-z0-9_-]*?(?:password|passwd|passphrase|passcode|token|secret|api[_-]?key|authorization|auth|session|cookie|signature|hmac|oauth|jwt|credential)[a-z0-9_-]*["']?\s*:\s*["']?[^\s"',;]+`)
	endpointBearerRe    = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[a-z0-9._~+/=-]{8,}`)
)

// checkEndpointCredentials refuses a value carrying
// credentials, in userinfo or in a query/fragment/matrix
// parameter. It scans the raw string instead of trusting
// url.Parse: a leading space, a "GET " method prefix or a bad
// escape makes Parse fail, which used to skip the userinfo
// check and store the credential. Backslashes are scanned as
// slashes, as browsers treat them in special-scheme URLs. The
// errors name no part of the value.
func checkEndpointCredentials(what, endpoint string) error {
	// Fullwidth spellings (ｔｏｋｅｎ＝…, user：pass＠host) are
	// folded first so they cannot slip past the ASCII scan.
	scan := strings.ReplaceAll(foldFullwidth(endpoint), "\\", "/")
	for rest := scan; ; {
		i := strings.Index(rest, "//")
		if i < 0 {
			break
		}
		authority := rest[i+2:]
		if j := strings.IndexAny(authority, "/?# \t"); j >= 0 {
			authority = authority[:j]
		}
		if strings.Contains(authority, "@") {
			return fmt.Errorf("%s must not carry userinfo credentials", what)
		}
		rest = rest[i+2:]
	}
	// Schemeless userinfo ("user:pass@host/x") has no "//"
	// for the scan above; a colon before an "@" in the first
	// segment is credential-shaped.
	first := scan
	if j := strings.IndexAny(first, "/?#"); j >= 0 {
		first = first[:j]
	}
	if at := strings.IndexByte(first, '@'); at > 0 && strings.Contains(first[:at], ":") {
		return fmt.Errorf("%s must not carry userinfo credentials", what)
	}
	if endpointColonCredRe.MatchString(scan) || endpointBearerRe.MatchString(scan) {
		return fmt.Errorf("%s must not carry credential parameters", what)
	}
	credentialParam := func(pair string) bool {
		// A bare name with no value ("…/auth/login", "?token")
		// carries no secret; only a key=value pair can.
		if !strings.Contains(pair, "=") &&
			!strings.Contains(strings.ToLower(pair), "%3d") {
			return false
		}
		// The key/value separator may itself be percent-encoded
		// ("token%3d…"); cut at whichever spelling comes first.
		key := pair
		if i := strings.Index(pair, "="); i >= 0 {
			key = pair[:i]
		}
		if i := strings.Index(strings.ToLower(pair), "%3d"); i >= 0 && i < len(key) {
			key = pair[:i]
		}
		// Peel bounded percent-encoding layers off the key
		// ("tok%2565n" is "token" to a double-decoding reader).
		for i := 0; i < 3; i++ {
			unescaped, err := url.QueryUnescape(key)
			if err != nil || unescaped == key {
				break
			}
			key = unescaped
		}
		return sensitiveEndpointParam(key)
	}
	hasCredentialParam := func(s string) bool {
		// Matrix parameters (";token=..." in a path segment),
		// ampersand parameters stranded in the path
		// ("/x&token=..."), and a bare credential segment
		// ("/token=.../") all carry the same secret.
		path := s
		if idx := strings.IndexAny(path, "?#"); idx >= 0 {
			path = path[:idx]
		}
		for _, seg := range strings.Split(path, "/") {
			for _, param := range strings.FieldsFunc(seg, func(r rune) bool {
				return r == ';' || r == '&'
			}) {
				if credentialParam(param) {
					return true
				}
			}
		}
		if idx := strings.IndexAny(s, "?#"); idx >= 0 {
			params := s[idx+1:]
			for _, pair := range strings.FieldsFunc(params, func(r rune) bool {
				return r == '&' || r == ';' || r == '#' || r == '?'
			}) {
				if credentialParam(pair) {
					return true
				}
			}
		}
		return false
	}
	// A double-encoded separator ("token%253d…") or a nested
	// encoded query ("next=%2Fhome%3Ftoken%3D…") is a
	// credential parameter to any reader who decodes it;
	// scan bounded decoded spellings too (wave 2B).
	for variant := scan; ; {
		if hasCredentialParam(variant) {
			return fmt.Errorf("%s must not carry credential parameters", what)
		}
		unescaped, err := url.PathUnescape(variant)
		if err != nil || unescaped == variant {
			break
		}
		variant = unescaped
	}
	return nil
}

// sensitiveEndpointParam reports whether a parameter name
// names credential material: an exact known name, a name
// whose last word (split on separators/camelCase) is a
// credential word (oauth_token, X-Amz-Security-Token,
// clientSecret), or a fused suffix (accessToken). A
// credential word as a mere prefix (token_count) is benign.
func sensitiveEndpointParam(key string) bool {
	key = strings.Trim(strings.TrimSpace(key), `"'`)
	// Array-style names (token[]=…, token[0]=…,
	// refresh_token[primary]=…) name the same credential
	// as the bare name (wave 9A).
	if i := strings.IndexByte(key, '['); i >= 0 {
		key = key[:i]
	}
	if sensitiveEndpointParams[strings.ToLower(key)] {
		return true
	}
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.TrimRight(string(cur), "0123456789"))
			cur = nil
		}
	}
	prevLower := false
	for _, r := range key {
		switch {
		case r == '-' || r == '_' || r == '.':
			flush()
			prevLower = false
		case r >= 'A' && r <= 'Z':
			if prevLower {
				flush()
			}
			cur = append(cur, r-'A'+'a')
			prevLower = false
		default:
			cur = append(cur, r)
			prevLower = r >= 'a' && r <= 'z'
		}
	}
	flush()
	if len(words) == 0 {
		return false
	}
	switch words[len(words)-1] {
	case "token", "secret", "key", "password", "passwd", "pwd",
		"signature", "sig", "credential", "credentials", "session",
		"auth", "authorization", "authentication", "authorisation",
		"jwt", "bearer", "otp", "csrf", "xsrf", "apikey", "passphrase",
		"cookie", "hmac", "totp", "passcode", "authcode", "assertion":
		return true
	case "code":
		// Bare "code" is the OAuth authorisation code; a
		// compound code is credential material only when
		// the qualifier says so (auth_code, verificationCode)
		// — status_code/country_code stay benign (wave 2B).
		if len(words) == 1 {
			return true
		}
		switch words[len(words)-2] {
		case "auth", "verification", "reset", "otp", "mfa",
			"invite", "access", "login", "security",
			"confirmation", "magic":
			return true
		}
	}
	joined := strings.Join(words, "")
	for _, suffix := range []string{"token", "secret", "sessionid",
		"jsessionid", "apikey", "secretkey", "authkey",
		"privatekey", "sessionkey", "accesskey",
		"passcode", "authcode", "verificationcode",
		"resetcode", "magiclink", "samlresponse"} {
		if strings.HasSuffix(joined, suffix) {
			return true
		}
	}
	return false
}

// normalizeOwner folds runs of ordinary whitespace to one
// space: tab and every Unicode space separator (Zs — NBSP,
// em/ideographic/narrow spaces, ...), so respelling the gap
// cannot split one owner into two. Line/paragraph separators
// are NOT folded: checkLabel refuses them.
func normalizeOwner(label string) string {
	label = strings.TrimSpace(label)
	return strings.Join(strings.FieldsFunc(label, func(r rune) bool {
		return r == '\t' || unicode.Is(unicode.Zs, r)
	}), " ")
}

// foldOwnerKey is the owner-identity comparison key: a
// homoglyph or fullwidth spelling ("аlice", "ａｌｉｃｅ")
// is visually the same owner as "alice", so it must not
// split one owner into two or take over a marker as a
// supposedly different owner (wave 9A). Case stays
// significant, as pinned. The stored label is unchanged;
// only comparison folds.
func foldOwnerKey(label string) string {
	return strings.Map(foldMarkerRune, label)
}
