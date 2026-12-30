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
	"encoding/base32"
	"encoding/base64"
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
	return decodeMarkerViewMode(s, withSpans, false, false)
}

// decodeMarkerViewMode is decodeMarkerView with an
// optional case-preserving view: encoded-echo masking
// (lane BE) needs the decoded units' original case,
// because base64 is case-sensitive, while marker
// spelling matching wants the lower-cased view.
func decodeMarkerViewMode(s string, withSpans, preserveCase, css bool) (view []byte, starts, ends []int) {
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
			if !preserveCase && 'A' <= b && b <= 'Z' {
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
			r, end, ok = decodeEscapeUnit(s, i, css)
		case '=':
			r, end, ok = decodeQuotedPrintableUnit(s, i)
		}
		if ok {
			// A decoded '%', '&' or '\\' can itself start
			// the next encoding layer over the following
			// original text (&#37;2d, &bsol;u002d, %26#45;):
			// chain cross-encoded
			// units so the view is what a decoding reader
			// sees (wave 14B).
			r, end = chainDecodedUnit(r, s, end, css)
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
// that follows it. Each layer must consume original
// bytes, so it always terminates.
func chainDecodedUnit(r rune, s string, end int, css bool) (rune, int) {
	// No fixed layer bound (lane CB fuzz): a run of
	// backslashes before an encoded spelling needs one
	// layer per introducer byte (five backslashes before
	// %62... exhausted the old bound of 4 and the marker
	// leaked; the failure recurred every six backslashes
	// as the main loop re-entered the chain). Each layer
	// must consume original bytes (end strictly grows),
	// so the loop always terminates, and the body
	// decoders parse in place — no synthetic copy of the
	// remaining text per layer.
	for {
		var decode func(string, int) (rune, int, bool)
		switch r {
		case '%':
			decode = decodePercentBody
		case '&':
			decode = decodeEntityBody
		case '\\':
			decode = func(s string, end int) (rune, int, bool) {
				return decodeEscapeBodyAt(s, end, css)
			}
		default:
			return r, end
		}
		r2, end2, ok := decode(s, end)
		if !ok || end2 <= end {
			return r, end
		}
		r, end = r2, end2
	}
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
	case 0x1f110 <= r && r <= 0x1f129: // parenthesised capitals
		return 'A' + r - 0x1f110
	case 0x1f130 <= r && r <= 0x1f149: // squared capitals
		return 'A' + r - 0x1f130
	case 0x1f150 <= r && r <= 0x1f169: // negative circled capitals
		return 'A' + r - 0x1f150
	case 0x1f170 <= r && r <= 0x1f189: // negative squared capitals
		return 'A' + r - 0x1f170
	case 0x1f1e6 <= r && r <= 0x1f1ff: // regional indicators
		return 'A' + r - 0x1f1e6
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
	'օ': 'o', 'ո': 'n', 'ս': 'u', // Armenian lookalikes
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
	return decodePercentBody(s, i+1)
}

// decodePercentBody is decodePercentUnit with the '%'
// already consumed: the hex pair starts at s[i]. It lets
// chainDecodedUnit re-decode a decoded '%' in place.
func decodePercentBody(s string, i int) (rune, int, bool) {
	if i+1 >= len(s) {
		return 0, i, false
	}
	hi, ok1 := hexDigit(s[i])
	lo, ok2 := hexDigit(s[i+1])
	if !ok1 || !ok2 {
		return 0, i, false
	}
	v := hi<<4 | lo
	end := i + 2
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
	return decodeEntityBody(s, i+1)
}

// decodeEntityBody is decodeEntityUnit with the '&'
// already consumed: the entity body starts at s[i]. It
// lets chainDecodedUnit re-decode a decoded '&' in place.
func decodeEntityBody(s string, i int) (rune, int, bool) {
	pos := i
	peeled := false
	for pos+4 <= len(s) && strings.EqualFold(s[pos:pos+4], "amp;") {
		pos += 4
		peeled = true
	}
	if pos >= len(s) || s[pos] != '#' {
		if j := strings.IndexByte(s[pos:], ';'); j >= 1 && j <= 9 {
			if r, ok := namedMarkerEntities[strings.ToLower(s[pos:pos+j])]; ok {
				return r, pos + j + 1, true
			}
		}
		if peeled {
			// A bare &amp; (or repeated) is '&' itself.
			return '&', pos, true
		}
		return 0, i, false
	}
	j := pos + 1
	base := 10
	if j < len(s) && (s[j] == 'x' || s[j] == 'X') {
		base = 16
		j++
	}
	start := j
	v := 0
	for j < len(s) {
		d, ok := hexDigit(s[j])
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
	if j < len(s) && s[j] == ';' {
		j++
	}
	return rune(v), j, true
}

// decodeQuotedPrintableUnit decodes one quoted-printable
// unit at s[i]=='=': =XX is the byte XX (mail/log pipelines
// echo a marker as b0la=2Dcanary=2D... or fully =62=30...),
// and a soft line break (=CRLF / =LF) is invisible
// (review 2026-12-26).
func decodeQuotedPrintableUnit(s string, i int) (rune, int, bool) {
	if i+1 < len(s) && s[i+1] == '\n' {
		return '\u200b', i + 2, true
	}
	if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
		return '\u200b', i + 3, true
	}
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

// hasQuotedPrintableUnit reports whether s carries a
// quoted-printable unit, so the MaskMarkers gate does not
// skip a fully QP-encoded echo (which contains neither
// "canary" nor a %, & or \\ introducer).
func hasQuotedPrintableUnit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			if _, _, ok := decodeQuotedPrintableUnit(s, i); ok {
				return true
			}
		}
	}
	return false
}

// decodeEscapeUnit decodes one JSON/JS escape unit at
// s[i]=='\\': \uXXXX, \u{XX}, \xXX, or an escaped
// punctuation character (\-, \/). An escape decoding to
// '\\' itself chains into a following u/x escape body, so
// the doubly-escaped \\u002d also decodes to '-'.
func decodeEscapeUnit(s string, i int, css bool) (rune, int, bool) {
	return decodeEscapeBodyAt(s, i+1, css)
}

// decodeEscapeBodyAt is decodeEscapeUnit with the
// backslash already consumed: the escaped character or
// u/x body starts at s[i]. It lets chainDecodedUnit
// re-decode a decoded backslash in place.
func decodeEscapeBodyAt(s string, i int, css bool) (rune, int, bool) {
	r, end, ok := decodeEscapeChar(s, i, css)
	if !ok {
		return 0, i, false
	}
	for !css && r == '\\' && end < len(s) && (s[end] == 'u' || s[end] == 'x') {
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

// decodeEscapeChar decodes the character after a
// backslash at s[i]: a u/x body, a whitespace escape, an
// octal escape, or escaped punctuation. In css mode it
// decodes a CSS identifier escape instead (wave3
// 2026-12-30): 1-6 hex digits naming a code point
// (\62 = 'b', \000062 = 'b') plus one optional
// whitespace terminator, or an escaped literal letter
// (\n = 'n'). The two readings of \62-style spellings
// conflict, so CSS is a separate view pass, never a
// replacement for the octal reading.
func decodeEscapeChar(s string, i int, css bool) (rune, int, bool) {
	if i >= len(s) {
		return 0, i, false
	}
	if css {
		if _, ok := hexDigit(s[i]); ok {
			v, end := 0, i
			for end < len(s) && end < i+6 {
				d, ok := hexDigit(s[end])
				if !ok {
					break
				}
				v = v<<4 | int(d)
				end++
			}
			// One whitespace terminator is consumed
			// (CRLF counts as one).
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
			if v == 0 || v > 0x10ffff ||
				(v >= 0xd800 && v <= 0xdfff) {
				v = 0xfffd
			}
			return rune(v), end, true
		}
		if s[i] < 0x80 && isAlphanumericByte(s[i]) {
			return rune(s[i]), i + 1, true
		}
	}
	if s[i] == 'u' || s[i] == 'x' {
		return decodeEscapeBody(s, i)
	}
	c := s[i]
	// Standard whitespace escapes as they appear literally
	// in log lines and JSON dumps (wave 14B).
	switch c {
	case 'n':
		return '\n', i + 1, true
	case 'r':
		return '\r', i + 1, true
	case 't':
		return '\t', i + 1, true
	case 'b':
		return '\b', i + 1, true
	case 'f':
		return '\f', i + 1, true
	case 'v':
		return '\v', i + 1, true
	}
	// JS/shell octal escapes: \055 is '-'.
	if '0' <= c && c <= '7' {
		v, end := 0, i
		for end < len(s) && end < i+3 && '0' <= s[end] && s[end] <= '7' {
			v = v*8 + int(s[end]-'0')
			end++
		}
		return rune(v), end, true
	}
	if c < 0x80 && !isAlphanumericByte(c) {
		return rune(c), i + 1, true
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
	// A JSON dump spells an astral letter (mathematical
	// bold 𝐛, circled, …) as a surrogate pair
	// (\ud835\udc1b); combine the pair so it folds like
	// the literal spelling (wave9 2026-12-30). A lone
	// surrogate stays a placeholder unit.
	if 0xd800 <= v && v <= 0xdbff && i+10 < len(s) &&
		s[i+5] == '\\' && s[i+6] == 'u' {
		lo := 0
		for k := 7; k <= 10; k++ {
			d, ok := hexDigit(s[i+k])
			if !ok {
				return rune(v), i + 5, true
			}
			lo = lo<<4 | int(d)
		}
		if 0xdc00 <= lo && lo <= 0xdfff {
			return rune(0x10000 + (v-0xd800)<<10 + lo - 0xdc00), i + 11, true
		}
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
	if needle == "" {
		return true
	}
	// Candidate enumeration (wave6 lane AE): a fold match
	// must carry needle[k] folded at offset k, so only
	// positions holding that byte (either case for a
	// letter) can start a match. Choosing the rarest
	// needle byte keeps verification rare on marker-free
	// text; every candidate is still verified in full, and
	// the non-ASCII rule above is tracked in the same
	// single pass, so the result is identical to the old
	// two-pass naive scan for every input.
	k := 0
	for i := 1; i < len(needle); i++ {
		if foldNeedleRarity(needle[i]) < foldNeedleRarity(needle[k]) {
			k = i
		}
	}
	lo := needle[k]
	hi := lo
	if 'a' <= lo && lo <= 'z' {
		hi = lo - 'a' + 'A'
	}
	nonASCII := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			nonASCII = true
			continue
		}
		if c != lo && c != hi {
			continue
		}
		start := i - k
		if start < 0 || start+len(needle) > len(s) {
			continue
		}
		match := true
		for j := 0; j < len(needle); j++ {
			d := s[start+j]
			if 'A' <= d && d <= 'Z' {
				d += 'a' - 'A'
			}
			if d != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return nonASCII
}

// foldNeedleRarity ranks needle bytes by rough frequency
// in English/JSON text (lower = rarer = better candidate
// anchor). Only the choice of anchor depends on it, never
// correctness.
func foldNeedleRarity(c byte) int {
	switch c {
	case 'e':
		return 12
	case 'a', 'i', 'o', 'n', 'r', 't', 'l', 's':
		return 11
	case 'u', 'd', 'c', 'm':
		return 10
	case 'p', 'g', 'h', 'b', 'f', 'y', 'w', 'k':
		return 5
	case 'v', 'x', 'z', 'j', 'q':
		return 2
	}
	return 1 // digits and punctuation anchor best
}

// maskExactMarkerSpellings replaces exact marker
// substrings (canonical prefix, any case, plus 32 hex
// digits, any case) with the hash form. It runs before
// the decoded-view pass so surrounding bytes that the
// view decoder would consume as an escape introducer
// cannot hide a raw marker.
func maskExactMarkerSpellings(s string) string {
	const markerLen = len(MarkerPrefix) + MarkerEntropyBytes*2
	if len(s) < markerLen || !containsFoldASCII(s, "canary") {
		return s
	}
	matchAt := func(i int) (string, bool) {
		if i+markerLen > len(s) ||
			!strings.EqualFold(s[i:i+len(MarkerPrefix)], MarkerPrefix) {
			return "", false
		}
		body := s[i+len(MarkerPrefix) : i+markerLen]
		for j := 0; j < len(body); j++ {
			c := body[j]
			if !(('0' <= c && c <= '9') ||
				('a' <= c && c <= 'f') ||
				('A' <= c && c <= 'F')) {
				return "", false
			}
		}
		return strings.ToLower(body), true
	}
	first := -1
	for i := 0; i+markerLen <= len(s); i++ {
		if _, ok := matchAt(i); ok {
			first = i
			break
		}
	}
	if first < 0 {
		return s
	}
	var out strings.Builder
	out.WriteString(s[:first])
	for i := first; i < len(s); {
		if body, ok := matchAt(i); ok {
			out.WriteString("canary-sha256:" + Hash(MarkerPrefix+body))
			i += markerLen
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

// maskTransformedMarkers masks marker spellings a
// transforming app plausibly echoes that the decoded
// view does not collapse (2026-12-25): ROT13, reversed,
// and hex byte pairs separated by space/colon/hyphen/
// comma (optionally 0x-prefixed). Each is gated on its
// recognisable prefix shape and replaced only when the
// transformed text actually contains a marker, so benign
// text is byte-identical.
func maskTransformedMarkers(s string) string {
	const markerLen = len(MarkerPrefix) + MarkerEntropyBytes*2
	if containsFoldASCII(s, "pnanel") {
		// Scan every occurrence (review 2026-12-26): a benign
		// ROT13 prefix before the real marker used to end the
		// scan with the marker still readable.
		for {
			rot := []byte(s)
			for i, c := range rot {
				switch {
				case 'a' <= c && c <= 'z':
					rot[i] = 'a' + (c-'a'+13)%26
				case 'A' <= c && c <= 'Z':
					rot[i] = 'A' + (c-'A'+13)%26
				}
			}
			lower := strings.ToLower(string(rot))
			masked := false
			for at := 0; ; {
				idx := strings.Index(lower[at:], MarkerPrefix)
				if idx < 0 {
					break
				}
				idx += at
				if idx+markerLen <= len(s) && Valid(lower[idx:idx+markerLen]) {
					s = s[:idx] + "canary-sha256:" +
						Hash(lower[idx:idx+markerLen]) + s[idx+markerLen:]
					masked = true
					break
				}
				// Mixed spelling: ROT13 prefix with the hex
				// body left plain still carries the body.
				if idx+markerLen <= len(s) &&
					isLowerHex(strings.ToLower(s[idx+len(MarkerPrefix):idx+markerLen])) {
					body := strings.ToLower(s[idx+len(MarkerPrefix) : idx+markerLen])
					s = s[:idx] + "canary-sha256:" +
						Hash(MarkerPrefix+body) + s[idx+markerLen:]
					masked = true
					break
				}
				at = idx + 1
			}
			if !masked {
				break
			}
		}
	}
	if containsFoldASCII(s, "yranac") {
		for {
			rev := make([]byte, len(s))
			for i := 0; i < len(s); i++ {
				rev[len(s)-1-i] = s[i]
			}
			lower := strings.ToLower(string(rev))
			masked := false
			for at := 0; ; {
				idx := strings.Index(lower[at:], MarkerPrefix)
				if idx < 0 {
					break
				}
				idx += at
				if idx+markerLen <= len(s) && Valid(lower[idx:idx+markerLen]) {
					start := len(s) - idx - markerLen
					s = s[:start] + "canary-sha256:" +
						Hash(lower[idx:idx+markerLen]) + s[start+markerLen:]
					masked = true
					break
				}
				at = idx + 1
			}
			if !masked {
				break
			}
		}
	}
	return maskSeparatedHexMarkers(s)
}

// maskSeparatedHexMarkers masks a hex echo spelled as
// separated byte pairs ("62:30:6c:...", "62 30 6c ...",
// "0x62,0x30,..."). A run of at least 44 pairs is decoded
// and replaced only when the decoding contains a marker.
func maskSeparatedHexMarkers(s string) string {
	if len(s) < 44*3-1 || !strings.ContainsAny(s, " :,-_.;|/\t\n\r") {
		return s
	}
	isHex := func(c byte) bool {
		_, ok := hexDigit(c)
		return ok
	}
	// parseRun parses a run of separated byte pairs from
	// i, returning the decoded bytes (only when collect),
	// the pair count and the end offset. The first pass
	// never collects (wave6 lane AE): a run shorter than
	// a marker cannot mask anything, so marker-free text
	// pays no allocation for its many short hex-looking
	// words; a long-enough run is re-parsed collecting,
	// which is deterministic and yields the same count
	// and end offset.
	parseRun := func(i int, collect bool) ([]byte, int, int) {
		var raw []byte
		pairs := 0
		j := i
		for {
			k := j
			if k+2 <= len(s) && s[k] == '0' &&
				(s[k+1] == 'x' || s[k+1] == 'X') {
				k += 2
			}
			if k+2 > len(s) || !isHex(s[k]) || !isHex(s[k+1]) {
				break
			}
			if collect {
				hi, _ := hexDigit(s[k])
				lo, _ := hexDigit(s[k+1])
				raw = append(raw, hi<<4|lo)
			}
			pairs++
			j = k + 2
			// One separator, then another pair must follow.
			if j < len(s) && strings.IndexByte(" :,-_.;|/\t\n\r", s[j]) >= 0 {
				next := j + 1
				if next < len(s) && s[next] == ' ' {
					next++
				}
				probe := next
				if probe+2 <= len(s) && s[probe] == '0' &&
					(s[probe+1] == 'x' || s[probe+1] == 'X') {
					probe += 2
				}
				if probe+2 <= len(s) && isHex(s[probe]) &&
					isHex(s[probe+1]) &&
					(probe+2 == len(s) || !isHex(s[probe+2])) {
					j = next
					continue
				}
			}
			break
		}
		return raw, pairs, j
	}
	for i := 0; i+2 <= len(s); i++ {
		if i > 0 && isAlphanumericByte(s[i-1]) {
			continue
		}
		_, pairs, j := parseRun(i, false)
		if pairs >= len(MarkerPrefix)+MarkerEntropyBytes*2 {
			raw, _, _ := parseRun(i, true)
			if markers := FindMarkers(
				strings.ToLower(string(raw))); len(markers) > 0 {
				return s[:i] + "canary-sha256:" + Hash(markers[0]) +
					maskSeparatedHexMarkers(s[j:])
			}
		}
		if pairs >= 2 {
			// A marker run starting inside this run would
			// already have decoded above; skip past it so
			// a long benign separated-hex string is one
			// linear scan, not a parse per pair.
			i = j - 1
		}
	}
	return s
}

// MaskMarkers replaces every canary marker in s — in any
// spelling decodeMarkerView collapses — with its hash
// form, so traces, recordings and evidence never carry a
// recoverable raw marker. The hash binds to the canonical
// marker, so every spelling masks identically. A
// marker-shaped prefix with a non-hex body is not a marker
// and stays readable.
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

// maskCSSMarkers masks markers spelled with CSS
// identifier escapes, using the CSS-reading view; all
// other text is preserved byte for byte.
func maskCSSMarkers(s string) string {
	view, starts, ends := decodeMarkerViewMode(s, true, false, true)
	var out strings.Builder
	last := 0
	changed := false
	for i := 0; i < len(view); {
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

func MaskMarkers(s string) string {
	// Length gate (lane BF): the shortest marker spelling
	// is 42 bytes ("b0la"+"canary"+32 hex, separators
	// optional; every encoded/fullwidth spelling is longer
	// in bytes), and the shortest encoded echo is longer
	// still (see maskEncodedMarkers). A shorter string
	// cannot contain either, so short scrubbed fields
	// (severity, CWE, method, labels) return untouched.
	// This is the AU necessary-condition gate, centralised
	// here so every caller gets it instead of copying it.
	if len(s) < 4+6+MarkerEntropyBytes*2 {
		return s
	}
	// CSS-escape pass first (wave3 2026-12-30): the
	// octal view can mask a CSS spelling under a wrong
	// hash (b0la-canary-\30 123…), so the CSS reading
	// gets its chance before every other pass.
	if hasCSSEscape(s) {
		s = maskCSSMarkers(s)
	}
	// Exact-spelling pre-pass (lane BJ fuzz): a '%'
	// glued directly before the marker ("%b0la-canary-…")
	// makes the decoded view consume "b0" as a percent
	// escape, so the view match misses a raw marker that
	// FindMarkers plainly sees. Mask exact canonical/
	// upper-case substrings first; separator and encoded
	// spellings still go through the view pass below.
	s = maskExactMarkerSpellings(s)
	s = maskTransformedMarkers(s)
	// Gate: every marker spelling contains "canary" in
	// some case, a '%', '&' or '\\' (encoded characters),
	// or a non-ASCII byte (fullwidth/homoglyph/zero-width
	// spellings; containsFoldASCII answers true for any
	// non-ASCII). Without one, no spelling can match. This
	// runs per scrubbed string in report rendering, where
	// markers are the rare case.
	// '<' (HTML-tag split) and NUL (raw UTF-16 echo) can
	// split every marker word, so neither "canary" nor an
	// encoding introducer need appear (review 2026-12-28).
	if !strings.ContainsAny(s, "%&\\<\x00") && !containsFoldASCII(s, "canary") &&
		!hasQuotedPrintableUnit(s) {
		// A base64/hex echo of the marker contains
		// neither "canary" nor an encoding introducer;
		// it is still the raw marker to any reader who
		// decodes it (lane B).
		return maskEncodedMarkers(s)
	}
	// One case-preserving view with spans serves both
	// the plain-spelling match (on a lower-cased copy)
	// and the encoded-echo view pass (lane BE), so the
	// scrub path decodes the string once.
	preserved, starts, ends := decodeMarkerViewMode(s, true, true, false)
	view := make([]byte, len(preserved))
	for i, b := range preserved {
		if 'A' <= b && b <= 'Z' {
			b += 'a' - 'A'
		}
		view[i] = b
	}
	// No contiguous-"b0la" gate: a tag/NUL split inside
	// the word (b0<span>la, UTF-16 b\x000\x00l\x00a) is
	// still the marker (review 2026-12-28); the matcher
	// itself anchors on 'b'.
	var out strings.Builder
	last := 0
	changed := false
	for i := 0; i < len(view); {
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
		return maskEncodedAfterLiteral(s, preserved, starts, ends)
	}
	out.WriteString(s[last:])
	return maskEncodedViewMarkers(maskEncodedMarkers(maskLiteralMarkers(out.String())))
}

// maskEncodedAfterLiteral runs the literal-marker pass
// before the encoded passes, reusing the prebuilt view
// only when the literal pass left s untouched.
func maskEncodedAfterLiteral(s string, view []byte, starts, ends []int) string {
	if lit := maskLiteralMarkers(s); lit != s {
		return maskEncodedViewMarkers(maskEncodedMarkers(lit))
	}
	return maskEncodedBoth(s, view, starts, ends)
}

// maskLiteralMarkers masks a marker spelled literally
// in s even when an encoding introducer directly before
// it makes the decoded view consume its first
// characters (lane BE, found by lane BJ fuzzing:
// "%b0la-canary-..." percent-decodes %b0 and the view
// never sees "b0la", yet the raw marker is right there
// in the text). The decoded-view pass remains the one
// that handles encoded spellings; this pass only adds
// the literal reading.
func maskLiteralMarkers(s string) string {
	if !containsFoldASCII(s, "b0la") {
		return s
	}
	lower := []byte(s)
	for i, b := range lower {
		if 'A' <= b && b <= 'Z' {
			lower[i] = b + 'a' - 'A'
		}
	}
	var out strings.Builder
	last := 0
	changed := false
	for i := 0; i+4 <= len(lower); {
		hexBody, matchEnd, ok := matchMarkerView(lower, i)
		if !ok {
			i++
			continue
		}
		out.WriteString(s[last:i])
		out.WriteString("canary-sha256:" + Hash(MarkerPrefix+hexBody))
		last = matchEnd
		changed = true
		i = matchEnd
	}
	if !changed {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

// encodedMarkerSignatures are the stable base64
// substrings of "b0la-canary-" (and its upper-case
// spelling) at each of the three byte alignments, plus
// the hex spellings of the prefix. They gate the decode
// scan below so ordinary base64/hex blobs are never
// decoded on the report-rendering path.
//
// Only characters wholly determined by the marker prefix
// may appear here (lane BE): at alignment 1 the first
// three base64 characters depend on the one prefix byte,
// and at alignment 2 the first three depend on the two
// prefix bytes, so the stable substring starts at the
// fourth character ("iMGxh...", not "hiMGxh..." — the
// 'h' only appears for prefix bytes whose second byte
// makes that group spell it, and "ab"+marker encodes to
// "YWJiMGxh...", which the old signature missed).
var encodedMarkerSignatures = []string{
	"YjBsYS1jYW5hcnkt", "IwbGEtY2FuYXJ5", "iMGxhLWNhbmFyeS",
	"QjBMQS1DQU5BUlkt", "IwTEEtQ0FOQVJZL", "CMExBLUNBTkFSWS",
	"62306c612d63616e6172792d", "42304c412d43414e4152592d",
	// Base32 / base32hex at each of the five byte
	// alignments (2026-12-25): the stable substring wholly
	// determined by the marker prefix, as above.
	"MIYGYYJNMNQW", "RDA3DBFVRWC3", "EMDMMEWWGYLO",
	"YRQNRQS2Y3BN", "CGBWGCLLDMFX",
	"C8O6OO9DCDGM", "H30R315LHM2R", "4C3CC4MM6OBE",
	"OHGDHGIQOR1D", "261M62BB3C5N",
	// Double-base64 at each alignment: the outer encoding
	// of the inner prefix signature.
	"WWpCc1lTMWpZ", "lqQnNZUzFqWV", "ZakJzWVMxall",
	// UTF-16LE/BE base64: "b\x00"+"0\x00"+... and the
	// byte-swapped spelling, at each alignment.
	"YgAwAGwAYQAt", "IAMABsAGEALQ", "iADAAbABhAC0",
	"AGIAMABsAGEA", "BiADAAbABhAC", "AYgAwAGwAYQA",
}

// encodedMarkerSignaturesLower is encodedMarkerSignatures
// lower-cased once, so the per-call scan below never
// lower-cases a signature (lane BF: the scan runs on
// every scrubbed string).
var encodedMarkerSignaturesLower = func() []string {
	out := make([]string, len(encodedMarkerSignatures))
	for i, sig := range encodedMarkerSignatures {
		out[i] = strings.ToLower(sig)
	}
	return out
}()

// encodedSignatureAutomaton is an Aho-Corasick automaton
// over encodedMarkerSignaturesLower (wave6 lane AE,
// 2026-12-25). The previous scan rescanned the whole body
// once per signature with a naive case-folding search —
// ~59% of oracle CanonicalHash time on marker-free bodies,
// the common case. The automaton answers the identical
// question ("does the ASCII-folded s contain any
// signature?") in one pass: transitions are completed for
// every alphabet byte, a byte outside the signature
// alphabet ([0-9a-z] after folding) cannot be part of any
// signature so it resets to the root, and a state is
// accepting exactly when some signature is a suffix of
// the text consumed so far. If a future signature ever
// leaves that alphabet, ok is false and the old scan runs
// unchanged, so adding a signature cannot silently break
// the gate.
var encodedSignatureAutomaton = buildEncodedSignatureAutomaton()

type encodedSignatureAC struct {
	next   [][36]int32
	out    []bool
	ok     bool
	always bool // an empty signature matches everything
}

func signatureAlphabetIndex(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'z':
		return int(c-'a') + 10
	}
	return -1
}

// signatureByteIndex maps a raw input byte to its folded
// automaton alphabet index, -1 for an ASCII byte outside
// the alphabet, and -2 for a non-ASCII byte.
var signatureByteIndex = func() (table [256]int8) {
	for i := range table {
		table[i] = -1
		if i >= 0x80 {
			table[i] = -2
		}
	}
	for c := byte('0'); c <= '9'; c++ {
		table[c] = int8(signatureAlphabetIndex(c))
	}
	for c := byte('a'); c <= 'z'; c++ {
		table[c] = int8(signatureAlphabetIndex(c))
		table[c-'a'+'A'] = table[c]
	}
	return table
}()

func buildEncodedSignatureAutomaton() encodedSignatureAC {
	ac := encodedSignatureAC{ok: true}
	newNode := func() int32 {
		var row [36]int32
		for i := range row {
			row[i] = -1
		}
		ac.next = append(ac.next, row)
		ac.out = append(ac.out, false)
		return int32(len(ac.next) - 1)
	}
	newNode() // root = 0
	for _, sig := range encodedMarkerSignaturesLower {
		if sig == "" {
			ac.always = true
			continue
		}
		state := int32(0)
		for i := 0; i < len(sig); i++ {
			idx := signatureAlphabetIndex(sig[i])
			if idx < 0 {
				return encodedSignatureAC{ok: false}
			}
			if ac.next[state][idx] < 0 {
				ac.next[state][idx] = newNode()
			}
			state = ac.next[state][idx]
		}
		ac.out[state] = true
	}
	// Breadth-first failure links, completing every
	// transition so the scan never walks failure chains.
	fail := make([]int32, len(ac.next))
	queue := make([]int32, 0, len(ac.next))
	for idx := 0; idx < 36; idx++ {
		child := ac.next[0][idx]
		if child < 0 {
			ac.next[0][idx] = 0
		} else {
			fail[child] = 0
			queue = append(queue, child)
		}
	}
	for len(queue) > 0 {
		state := queue[0]
		queue = queue[1:]
		if ac.out[fail[state]] {
			ac.out[state] = true
		}
		for idx := 0; idx < 36; idx++ {
			child := ac.next[state][idx]
			if child < 0 {
				ac.next[state][idx] = ac.next[fail[state]][idx]
			} else {
				fail[child] = ac.next[fail[state]][idx]
				queue = append(queue, child)
			}
		}
	}
	return ac
}

// encodedSignatureHit reports whether s carries an
// encoded-prefix signature under case folding, exactly as
// the previous Contains/ToLower scan did, but in one
// automaton pass on the ASCII path (the hot scrub path)
// and without allocating a lower-cased copy of s.
// Non-ASCII text keeps the old ToLower scan: Unicode
// lower-casing can fold a rune onto an ASCII signature
// letter (Kelvin sign to k), and preserving that hit
// semantics exactly matters more than the allocation on
// that rarer path. A hit found before the first
// non-ASCII byte is still a hit under the old scan:
// ToLower maps the ASCII bytes of that occurrence onto
// the lower-case signature, so returning early cannot
// change the answer.
func encodedSignatureHit(s string) bool {
	ac := &encodedSignatureAutomaton
	if ac.ok {
		if ac.always {
			return true
		}
		state := int32(0)
		for i := 0; i < len(s); i++ {
			idx := signatureByteIndex[s[i]]
			if idx < 0 {
				if idx == -2 { // non-ASCII byte
					goto unicodePath
				}
				// Chunk separators (review 2026-12-26):
				// an echo wrapped as "YjBsYS1j.YW5hcnkt..."
				// splits the signature itself, so separators
				// do not reset the scan. This only loosens
				// the gate; decoding still verifies exactly.
				if isEncodedWhitespace(s[i]) || s[i] == '.' ||
					s[i] == ':' || s[i] == ';' || s[i] == '|' {
					continue
				}
				state = 0
				continue
			}
			state = ac.next[state][idx]
			if ac.out[state] {
				return true
			}
		}
		return false
	}
unicodePath:
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if !ascii {
		lower := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\n' || r == '\r' ||
				r == '.' || r == ':' || r == ';' || r == '|' {
				return -1
			}
			return r
		}, strings.ToLower(s))
		for _, sig := range encodedMarkerSignaturesLower {
			if strings.Contains(lower, sig) {
				return true
			}
		}
		return false
	}
	for _, sig := range encodedMarkerSignaturesLower {
		if containsFoldLowerASCII(s, sig) {
			return true
		}
	}
	return false
}

// containsFoldLowerASCII reports whether ASCII s contains
// the already-lowercase ASCII needle under ASCII case
// folding. Allocation-free; callers guarantee s is ASCII.
func containsFoldLowerASCII(s, needle string) bool {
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

// maskEncodedMarkers masks a marker echoed back
// base64- or hex-encoded as a whole token (lane B): a
// transforming app that encodes the private field it
// leaks must not put a decodable raw marker into a
// trace. Only tokens carrying an encoded-prefix
// signature are decoded, and a token is replaced only
// when its decoding actually contains a marker, so
// unrelated encoded data stays readable. An echo split
// by whitespace (MIME-style wrapping, lane BE) is joined
// chunk by chunk and replaced only once the joined
// decoding contains the marker, so benign neighbouring
// words are never eaten.
func maskEncodedMarkers(s string) string {
	// Length gate (lane BF): a token is replaced only when
	// its decoding contains the full 44-char marker, so
	// the shortest echo is a 59-char base64 token (88
	// hex). A shorter string cannot contain one.
	if len(s) < 59 {
		return s
	}
	if !encodedSignatureHit(s) {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); {
		if !isEncodedTokenByte(s[i]) {
			out.WriteByte(s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && isEncodedTokenByte(s[j]) {
			j++
		}
		if masked, end, ok := maskEncodedSpan(s, i, j); ok {
			out.WriteString(masked)
			i = consumeEncodedPadding(s, end)
			continue
		}
		out.WriteString(s[i:j])
		i = j
	}
	return out.String()
}

// maskEncodedSpan tries the token s[i:j] alone, then
// joined with each following whitespace-separated token
// chunk (bounded), returning the replacement text and
// the end of the span it covers. When the marker echo
// starts after the first chunk (a benign word before a
// wrapped echo), the benign prefix is kept verbatim.
func maskEncodedSpan(s string, i, j int) (string, int, bool) {
	type chunk struct{ joinedAt, origAt, length int }
	chunks := []chunk{{0, i, j - i}}
	joined := s[i:j]
	end := j
	for joins := 0; ; joins++ {
		if masked, start, ok := maskEncodedTokenAt(joined); ok {
			if start >= chunks[0].length {
				// Map the echo start in joined back to
				// the original text and keep what
				// precedes it.
				for _, c := range chunks {
					if start < c.joinedAt+c.length {
						orig := c.origAt + (start - c.joinedAt)
						return s[i:orig] + masked, end, true
					}
				}
			}
			return masked, end, true
		}
		if joins >= 16 {
			return "", j, false
		}
		k := end
		// Chunk separators beyond whitespace (review
		// 2026-12-26): structured logs wrap an echo as
		// "YjBsYS1j.YW5hcnkt...." or with ':'/';'/'|'.
		// Joining only ever replaces when the joined
		// decoding actually contains a marker.
		for k < len(s) && (isEncodedWhitespace(s[k]) ||
			s[k] == '.' || s[k] == ':' || s[k] == ';' || s[k] == '|') {
			k++
		}
		if k == end || k >= len(s) || !isEncodedTokenByte(s[k]) {
			return "", j, false
		}
		end = k
		for end < len(s) && isEncodedTokenByte(s[end]) {
			end++
		}
		chunks = append(chunks, chunk{len(joined), k, end - k})
		joined += s[k:end]
		if len(joined) > 1<<20 {
			return "", j, false
		}
	}
}

func isEncodedWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// consumeEncodedPadding skips the echo's own base64
// padding (one or two '=' not followed by more token
// text) so the hash form is not left wearing it.
func consumeEncodedPadding(s string, j int) int {
	n := 0
	for j+n < len(s) && s[j+n] == '=' && n < 3 {
		n++
	}
	if n == 0 || n > 2 {
		return j
	}
	if j+n < len(s) && isEncodedTokenByte(s[j+n]) {
		return j
	}
	return j + n
}

// maskEncodedViewMarkers masks an encoded echo whose
// own spelling is percent/entity/escape/fullwidth/
// zero-width encoded (lane BE): the case-preserving
// marker view collapses those spellings back to the
// literal echo, and the span map replaces the exact
// original spelling. Unrelated encoded data is returned
// byte-identical.
// maskEncodedBoth runs the literal encoded pass, then
// the view pass, reusing a prebuilt view when the
// literal pass left s untouched.
func maskEncodedBoth(s string, view []byte, starts, ends []int) string {
	if lit := maskEncodedMarkers(s); lit != s {
		return maskEncodedViewMarkers(lit)
	}
	return maskEncodedViewMarkersView(s, view, starts, ends)
}

func maskEncodedViewMarkers(s string) string {
	if len(s) < 59 {
		return s
	}
	view, starts, ends := decodeMarkerViewMode(s, true, true, false)
	return maskEncodedViewMarkersView(s, view, starts, ends)
}

func maskEncodedViewMarkersView(s string, view []byte, starts, ends []int) string {
	if len(s) < 59 {
		return s
	}
	if !encodedSignatureHit(string(view)) {
		return s
	}
	var out strings.Builder
	last := 0
	changed := false
	for i := 0; i < len(view); {
		if !isEncodedTokenByte(view[i]) {
			i++
			continue
		}
		j := i
		for j < len(view) && isEncodedTokenByte(view[j]) {
			j++
		}
		type chunk struct{ joinedAt, viewAt, length int }
		chunks := []chunk{{0, i, j - i}}
		joined := string(view[i:j])
		end := j
		masked, start, ok := maskEncodedTokenAt(joined)
		for joins := 0; !ok && joins < 16; joins++ {
			k := end
			for k < len(view) && (view[k] == ' ' || view[k] == '.' ||
				view[k] == ':' || view[k] == ';' || view[k] == '|') {
				k++
			}
			if k == end || k >= len(view) || !isEncodedTokenByte(view[k]) {
				break
			}
			end = k
			for end < len(view) && isEncodedTokenByte(view[end]) {
				end++
			}
			chunks = append(chunks, chunk{len(joined), k, end - k})
			joined += string(view[k:end])
			if len(joined) > 1<<20 {
				break
			}
			masked, start, ok = maskEncodedTokenAt(joined)
		}
		if !ok {
			i = j
			continue
		}
		// Consume the echo's padding in the view too.
		n := 0
		for end+n < len(view) && view[end+n] == '=' && n < 3 {
			n++
		}
		if n <= 2 && (end+n >= len(view) || !isEncodedTokenByte(view[end+n])) {
			end += n
		}
		replAt := i
		if start >= chunks[0].length {
			for _, c := range chunks {
				if start < c.joinedAt+c.length {
					replAt = c.viewAt + (start - c.joinedAt)
					break
				}
			}
		}
		out.WriteString(s[last:starts[replAt]])
		out.WriteString(masked)
		last = ends[end-1]
		changed = true
		i = end
	}
	if !changed {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

func isEncodedTokenByte(c byte) bool {
	// '=' is excluded: it separates key=value text from
	// the encoded echo, and base64 padding is rebuilt
	// before decoding.
	return isAlphanumericByte(c) || c == '+' || c == '/' ||
		c == '-' || c == '_'
}

// maskEncodedTokenAt decodes token (and, lane BE, the
// substring starting at an embedded signature, so text
// glued directly onto the echo does not defeat it) as
// hex or base64 and returns the hash form when the
// decoding contains a marker in any spelling, plus the
// candidate start that decoded to it, so a
// whitespace-joined span can keep benign text before
// the echo itself.
func maskEncodedTokenAt(token string) (string, int, bool) {
	for _, start := range encodedCandidateStarts(token) {
		if masked, ok := maskEncodedCandidate(token[start:]); ok {
			return masked, start, true
		}
	}
	return "", 0, false
}

// encodedCandidateStarts returns 0 plus, for each
// signature occurrence, the offsets a glued echo could
// start at: the signature itself (alignment 0 / hex) and
// up to three characters before it (the alignment 1/2
// stable substring starts at the echo's fourth
// character).
func encodedCandidateStarts(token string) []int {
	starts := []int{0}
	seen := map[int]bool{0: true}
	lower := strings.ToLower(token)
	for _, sig := range encodedMarkerSignaturesLower {
		for at := 0; ; {
			idx := strings.Index(lower[at:], sig)
			if idx < 0 {
				break
			}
			idx += at
			for delta := -8; delta <= 0; delta++ {
				if start := idx + delta; start > 0 && !seen[start] {
					seen[start] = true
					starts = append(starts, start)
				}
			}
			at = idx + 1
		}
	}
	sort.Ints(starts)
	return starts
}

func maskEncodedCandidate(token string) (string, bool) {
	// Hex spelling: all-hex candidate whose decoding
	// contains a marker. An odd trailing nibble (glued
	// text after the echo) is trimmed.
	if len(token) >= 2*len(MarkerPrefix) {
		hexToken := token
		if len(hexToken)%2 != 0 {
			hexToken = hexToken[:len(hexToken)-1]
		}
		if raw, err := hex.DecodeString(hexToken); err == nil {
			if masked, ok := decodedMarkerHash(raw); ok {
				return masked, true
			}
		}
	}
	// Base32 spelling (standard or hex alphabet, any
	// case, padded or not; 2026-12-25). The token may
	// carry glued text after the echo, so bounded prefix
	// lengths around the 72-char minimum echo are tried
	// as well as the whole token.
	if len(token) >= 71 {
		upper := strings.ToUpper(token)
		// 71 chars is the unpadded 44-byte echo (72 with
		// its single '=' pad, which tokenisation strips).
		lengths := []int{len(upper)}
		for _, n := range []int{71, 72, 79, 80, 87, 88, 95, 96} {
			if n < len(upper) {
				lengths = append(lengths, n)
			}
		}
		for _, n := range lengths {
			variant := upper[:n]
			variant += strings.Repeat("=", (8-len(variant)%8)%8)
			for _, enc := range []*base32.Encoding{
				base32.StdEncoding, base32.HexEncoding,
			} {
				raw, err := enc.DecodeString(variant)
				if err != nil {
					continue
				}
				if masked, ok := decodedMarkerHash(raw); ok {
					return masked, true
				}
			}
		}
	}
	// Base64 spelling (standard or URL alphabet, padded
	// or not). The token may encode text around the
	// marker; the whole token is replaced, as the
	// surrounding bytes are part of the encoded echo.
	if len(token) < 16 {
		return "", false
	}
	variants := []string{token}
	if rem := len(token) % 4; rem != 0 {
		variants = append(variants, token[:len(token)-rem])
	}
	for _, variant := range variants {
		padded := variant
		for len(padded)%4 != 0 {
			padded += "="
		}
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.URLEncoding,
			base64.RawStdEncoding, base64.RawURLEncoding,
		} {
			raw, err := enc.DecodeString(padded)
			if err != nil {
				raw, err = enc.DecodeString(variant)
				if err != nil {
					continue
				}
			}
			if masked, ok := decodedMarkerHash(raw); ok {
				return masked, true
			}
		}
	}
	return "", false
}

// decodedMarkerHash returns the hash form when raw
// contains a marker in any spelling MaskMarkers
// collapses (exact, upper-case, separator, encoded
// again — raw is always shorter than the token it came
// from, so the recursion terminates). A raw that merely
// carries the hash form is not marker material and does
// not count: the hash form is the allowed report form.
func decodedMarkerHash(raw []byte) (string, bool) {
	// A UTF-16LE/BE echo decodes to the marker with a NUL
	// beside every byte; stripping NULs recovers the
	// spelling (2026-12-25). A marker split by NULs in
	// any other way is the same recoverable material.
	if strings.IndexByte(string(raw), 0) >= 0 {
		stripped := make([]byte, 0, len(raw))
		for _, b := range raw {
			if b != 0 {
				stripped = append(stripped, b)
			}
		}
		if markers := FindMarkers(strings.ToLower(string(stripped))); len(markers) > 0 {
			return "canary-sha256:" + Hash(markers[0]), true
		}
	}
	if markers := FindMarkers(strings.ToLower(string(raw))); len(markers) > 0 {
		return "canary-sha256:" + Hash(markers[0]), true
	}
	masked := MaskMarkers(string(raw))
	if masked == string(raw) {
		return "", false
	}
	for at := 0; ; {
		idx := strings.Index(masked[at:], "canary-sha256:")
		if idx < 0 {
			return "", false
		}
		idx += at
		hash := masked[idx+len("canary-sha256:"):]
		if len(hash) >= 64 && isLowerHex(hash[:64]) &&
			!strings.Contains(string(raw), "canary-sha256:"+hash[:64]) {
			return "canary-sha256:" + hash[:64], true
		}
		at = idx + 1
	}
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if !('0' <= s[i] && s[i] <= '9' || 'a' <= s[i] && s[i] <= 'f') {
			return false
		}
	}
	return len(s) > 0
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
	if len(rest) == 0 || rest[0] != 'b' {
		return "", i, false
	}
	// HTML tags/comments and NUL bytes (a raw UTF-16LE/BE
	// echo puts one beside every character) may split the
	// marker anywhere — inside "b0la"/"canary" as well as
	// between parts and hex digits (review 2026-12-28,
	// wave X). The exact word + 32-hex shape still has
	// to be there once the splits are skipped.
	j := 0
	expect := func(word string) bool {
		for k := 0; k < len(word); k++ {
			if k > 0 {
				j = skipMarkerSplits(rest, j)
			}
			if j >= len(rest) || rest[j] != word[k] {
				return false
			}
			j++
		}
		return true
	}
	skipSeparators := func() {
		for {
			j = skipMarkerSplits(rest, j)
			if j < len(rest) && isMarkerSeparator(rest[j]) {
				j++
				continue
			}
			return
		}
	}
	if !expect("b0la") {
		return "", i, false
	}
	skipSeparators()
	if !expect("canary") {
		return "", i, false
	}
	skipSeparators()
	var hexBody [MarkerEntropyBytes * 2]byte
	for n := 0; n < len(hexBody); n++ {
		if n > 0 {
			// A separator run between hex digits (grouped
			// hex: "01  23", "0123, 4567") still spells
			// the same body, provided a hex digit follows
			// the run (wave 14B).
			k := j
			for {
				k = skipMarkerSplits(rest, k)
				if k < len(rest) && isMarkerSeparator(rest[k]) {
					k++
					continue
				}
				break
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

// skipMarkerSplits skips HTML tags/comments and NUL
// bytes at view[j:] — the splits a rendered page or a
// UTF-16 echo puts inside a marker without changing what
// it reads as.
func skipMarkerSplits(view []byte, j int) int {
	for j < len(view) {
		if view[j] == 0 {
			j++
			continue
		}
		if end, ok := htmlTagEnd(view, j); ok {
			j = end
			continue
		}
		return j
	}
	return j
}

// htmlTagEnd reports whether view[j:] starts an HTML tag
// or comment (<b>, </span>, <span class="x">, <!--x-->)
// and returns the index just past it. The scan is
// bounded so a stray '<' in benign text stays cheap and
// a '<' with no closing '>' is not a tag.
func htmlTagEnd(view []byte, j int) (int, bool) {
	const maxTag = 512
	if j+1 >= len(view) || view[j] != '<' {
		return j, false
	}
	limit := j + maxTag
	if limit > len(view) {
		limit = len(view)
	}
	if j+3 < len(view) && string(view[j:j+4]) == "<!--" {
		for k := j + 4; k+2 < limit; k++ {
			if string(view[k:k+3]) == "-->" {
				return k + 3, true
			}
		}
		return j, false
	}
	k := j + 1
	if view[k] == '/' {
		k++
	} else if view[k] == '!' || view[k] == '?' {
		k++
	} else if !('a' <= view[k] && view[k] <= 'z') {
		return j, false
	}
	if k >= len(view) || !('a' <= view[k] && view[k] <= 'z') {
		// <!DOCTYPE ...> / <?...?> have no tag name to
		// check beyond the introducer.
		if view[j+1] != '!' && view[j+1] != '?' {
			return j, false
		}
	} else {
		for k < limit && (isAlphanumericByte(view[k]) ||
			view[k] == '-' || view[k] == ':' || view[k] == '_') {
			k++
		}
	}
	var quote byte
	for ; k < limit; k++ {
		switch {
		case quote != 0:
			if view[k] == quote {
				quote = 0
			}
		case view[k] == '"' || view[k] == '\'':
			quote = view[k]
		case view[k] == '>':
			return k + 1, true
		case view[k] == '<':
			return j, false
		}
	}
	return j, false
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

// maskedBindingField renders a binding field for reports:
// marker spellings masked, and a field carrying credential
// material (a token parameter, userinfo, a provider secret)
// redacted whole — a hand-built Canary bypasses Register's
// refusal, so printing must not leak what Register would
// have refused (review 2026-12-26).
func maskedBindingField(v string) string {
	if checkEndpointCredentials("", v) != nil {
		return "{redacted}"
	}
	return MaskMarkers(v)
}

// carriesMarkerBody reports whether a binding field carries
// this canary's 32-hex body, contiguous or separator-split,
// in any case. The body alone is the whole secret — the
// prefix is a public constant — so a field naming just the
// body reconstructs the raw marker wherever it prints
// (lane Q 2026-12-29). Encoded spellings of the body count
// too (lane BD 2026-12-29): percent/entity/escape/fullwidth
// forms collapse in the marker view, and base64, hex-of-hex,
// ROT13 and reversed forms are exact transforms of a
// 128-bit secret. An unrelated 32-hex value (a plain
// object id) does not match and stays printable.
func carriesMarkerBody(field, marker string) bool {
	if !Valid(marker) {
		return false
	}
	body := marker[len(MarkerPrefix):]
	compactOf := func(view []byte) string {
		var b strings.Builder
		for _, c := range view {
			if ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') {
				b.WriteByte(c)
			}
		}
		return b.String()
	}
	view, _, _ := decodeMarkerView(field, false)
	compact := compactOf(view)
	if hasCSSEscape(field) {
		// A CSS-escaped body (\30 123…) reconstructs
		// the marker just as plainly (wave3).
		cssView, _, _ := decodeMarkerViewMode(field, false, false, true)
		compact += "\x00" + compactOf(cssView)
	}
	rot13 := strings.Map(func(r rune) rune {
		switch {
		case 'a' <= r && r <= 'm':
			return r + 13
		case 'n' <= r && r <= 'z':
			return r - 13
		}
		return r
	}, body)
	reversed := []byte(body)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	for _, form := range []string{
		body, rot13, string(reversed),
		hex.EncodeToString([]byte(body)),
	} {
		if strings.Contains(compact, form) {
			return true
		}
	}
	// Base64 is case-sensitive: compare in the
	// case-preserving view, separators dropped.
	preserved, _, _ := decodeMarkerViewMode(field, false, true, false)
	keep := func(extra string) string {
		var out strings.Builder
		for _, c := range preserved {
			if ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
				('0' <= c && c <= '9') || strings.IndexByte(extra, c) >= 0 {
				out.WriteByte(c)
			}
		}
		return out.String()
	}
	std, urlSafe := keep("+/="), keep("-_=")
	for _, form := range []string{
		base64.StdEncoding.EncodeToString([]byte(body)),
		base64.RawStdEncoding.EncodeToString([]byte(body)),
	} {
		if strings.Contains(std, form) {
			return true
		}
	}
	for _, form := range []string{
		base64.URLEncoding.EncodeToString([]byte(body)),
		base64.RawURLEncoding.EncodeToString([]byte(body)),
	} {
		if strings.Contains(urlSafe, form) {
			return true
		}
	}
	return false
}

// maskedBindingFieldFor is maskedBindingField plus the
// hex-body rule for this canary's own marker.
func maskedBindingFieldFor(v, marker string) string {
	if carriesMarkerBody(v, marker) {
		return "{redacted}"
	}
	return maskedBindingField(v)
}

// String renders the canary hash-only, so logging or
// formatting one (%v/%+v/%s/%q, slog) can never leak the
// raw marker. Binding fields are masked too: a hand-built
// Canary that smuggles the marker into ObjectID or
// SourceEndpoint is still safe to print (wave 14B).
func (c Canary) String() string {
	return "Canary{MarkerHash:" + strconv.Quote(c.markerHash()) +
		", OwnerLabel:" + strconv.Quote(maskedBindingFieldFor(c.OwnerLabel, c.Marker)) +
		", ObjectID:" + strconv.Quote(maskedBindingFieldFor(c.ObjectID, c.Marker)) +
		", SourceEndpoint:" + strconv.Quote(maskedBindingFieldFor(c.SourceEndpoint, c.Marker)) + "}"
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
		OwnerLabel:     maskedBindingFieldFor(c.OwnerLabel, c.Marker),
		ObjectID:       maskedBindingFieldFor(c.ObjectID, c.Marker),
		SourceEndpoint: maskedBindingFieldFor(c.SourceEndpoint, c.Marker),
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
		slog.String("owner_label", maskedBindingFieldFor(c.OwnerLabel, c.Marker)),
		slog.String("object_id", maskedBindingFieldFor(c.ObjectID, c.Marker)),
		slog.String("source_endpoint", maskedBindingFieldFor(c.SourceEndpoint, c.Marker)),
	)
}

// Registry holds every canary planted in a run, keyed by
// marker. It is the oracle's ground truth for "whose
// marker is this?" and the cleanup list for teardown.
// Safe for concurrent use. The zero value is ready to use;
// a nil *Registry reads as empty and refuses writes rather
// than panicking (lane Q 2026-12-29).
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
	if r == nil {
		return false, errors.New("canary registry is nil")
	}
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
	// The hex body alone reconstructs the marker (the
	// prefix is public): no binding field may carry it,
	// however split or cased (lane Q 2026-12-29). The
	// error names no part of the value.
	for _, field := range []string{c.OwnerLabel, c.ObjectID, c.SourceEndpoint} {
		if carriesMarkerBody(field, c.Marker) {
			return false, errors.New("canary binding field must not contain the marker body")
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byMarker == nil {
		r.byMarker = map[string]Canary{}
	}
	if prev, ok := r.byMarker[c.Marker]; ok {
		if foldOwnerKey(prev.OwnerLabel) != foldOwnerKey(c.OwnerLabel) {
			return true, fmt.Errorf("canary %s already registered to %q, cannot reassign to %q",
				Hash(c.Marker), maskedBindingFieldFor(prev.OwnerLabel, c.Marker),
				maskedBindingFieldFor(c.OwnerLabel, c.Marker))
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
	if r == nil {
		return "", false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.byMarker[marker]
	return c.OwnerLabel, ok
}

// Lookup returns the full canary record for marker.
func (r *Registry) Lookup(marker string) (Canary, bool) {
	if r == nil {
		return Canary{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.byMarker[marker]
	return c, ok
}

// ForOwner returns every canary owned by ownerLabel,
// sorted by marker for determinism.
func (r *Registry) ForOwner(ownerLabel string) []Canary {
	if r == nil {
		return nil
	}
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
	if r == nil {
		return []Canary{}
	}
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
	if r == nil {
		return false
	}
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
	if r == nil {
		return 0
	}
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
	if MaskMarkers(value) != value {
		// Encoded/transformed spellings (base64, hex, ROT13,
		// quoted-printable) are the marker to any reader who
		// decodes them; storing one in a label or binding
		// leaks it into every cleanup list (review
		// 2026-12-26).
		return fmt.Errorf("%s must not contain a raw canary marker", what)
	}
	for _, seg := range strings.FieldsFunc(value, func(r rune) bool {
		return r == '/' || r == '?' || r == '#' || r == '&' ||
			r == ';' || r == '=' || r == ' ' || r == '\t'
	}) {
		if jwtShapedSegment(seg) || secretPrefixedSegment(seg) {
			return fmt.Errorf("%s must not carry credential material", what)
		}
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
	endpointColonCredRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_-])["']?[a-z0-9_-]*?(?:password|passwd|passphrase|passcode|token|secret|api[_-]?key|authorization|auth|session|cookie|signature|hmac|oauth|jwt|credential|sid|refresh|pass|pin|cred|sso)[a-z0-9_-]*["']?\s*:\s*["']?[^\s"',;]+`)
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
	// A bare JWT or provider-secret-shaped segment (a
	// reset token in a path, a token pasted as the object
	// id) is credential material even with no parameter
	// name attached (2026-12-25); it would print in every
	// cleanup list and export. Ordinary object ids
	// (numeric, UUID, slug) are unaffected.
	for _, seg := range strings.FieldsFunc(endpoint, func(r rune) bool {
		return r == '/' || r == '?' || r == '#' || r == '&' ||
			r == ';' || r == '=' || r == ' ' || r == '\t'
	}) {
		if jwtShapedSegment(seg) || secretPrefixedSegment(seg) {
			return fmt.Errorf("%s must not carry credential parameters", what)
		}
	}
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

// jwtShapedSegment reports whether seg is a three-part
// base64url token whose header decodes to a JSON object
// naming an alg — a JWT, not a dotted slug or version.
func jwtShapedSegment(seg string) bool {
	parts := strings.Split(seg, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if len(part) < 8 {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !isAlphanumericByte(c) && c != '-' && c != '_' &&
				c != '+' && c != '/' && c != '=' {
				return false
			}
		}
	}
	header := strings.NewReplacer("+", "-", "/", "_").Replace(
		strings.TrimRight(parts[0], "="))
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return false
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil {
		return false
	}
	for key := range obj {
		if strings.EqualFold(key, "alg") {
			return true
		}
	}
	return false
}

// secretPrefixedSegment reports whether seg starts with a
// known provider credential prefix.
func secretPrefixedSegment(seg string) bool {
	lower := strings.ToLower(seg)
	for _, prefix := range []string{
		"sk-", "sk_live", "sk_test", "ghp_", "gho_", "ghu_",
		"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
		"xoxa-", "xoxp-", "xoxr-", "xoxs-", "akia", "asia",
		"aiza", "ya29.",
	} {
		if strings.HasPrefix(lower, prefix) && len(seg) > len(prefix)+4 {
			return true
		}
	}
	return false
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
		"cookie", "hmac", "totp", "passcode", "authcode", "assertion",
		"sid", "sess", "refresh", "pass", "pin", "cred",
		"sso", "saml", "oidc":
		return true
	case "value", "val", "data", "content":
		// token.value / session.data carry the credential
		// itself, unlike token_count (review 2026-12-26).
		if len(words) >= 2 {
			switch words[len(words)-2] {
			case "token", "secret", "session", "auth",
				"credential", "password", "jwt", "cookie":
				return true
			}
		}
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
	var b strings.Builder
	for _, r := range label {
		switch r {
		case '\ufb00':
			b.WriteString("ff")
		case '\ufb01':
			b.WriteString("fi")
		case '\ufb02':
			b.WriteString("fl")
		case '\ufb03':
			b.WriteString("ffi")
		case '\ufb04':
			b.WriteString("ffl")
		case '\ufb05', '\ufb06':
			b.WriteString("st")
		default:
			b.WriteRune(foldMarkerRune(r))
		}
	}
	return b.String()
}
