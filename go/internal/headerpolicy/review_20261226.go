package headerpolicy

import (
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// foldExtraLetter folds mathematical alphanumeric, circled,
// parenthesised, squared, regional-indicator, small-cap and
// modifier letters to the ASCII letter they imitate
// (2026-12-26 wave-6, sibling parity): a disguised spelling
// must judge and aggregate like the plain one.
func foldExtraLetter(r rune) (rune, bool) {
	for _, base := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0,
		0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670,
	} {
		if r >= base && r < base+26 {
			return 'A' + r - base, true
		}
		if r >= base+26 && r < base+52 {
			return 'a' + r - base - 26, true
		}
	}
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6, true
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0, true
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c, true
	case r >= 0x1f130 && r <= 0x1f149:
		return 'A' + r - 0x1f130, true
	case r >= 0x1f150 && r <= 0x1f169:
		return 'A' + r - 0x1f150, true
	case r >= 0x1f170 && r <= 0x1f189:
		return 'A' + r - 0x1f170, true
	case r >= 0x1f1e6 && r <= 0x1f1ff:
		return 'A' + r - 0x1f1e6, true
	}
	if folded, ok := smallCapModifier[r]; ok {
		return folded, true
	}
	return r, false
}

var smallCapModifier = map[rune]rune{
	'ᴀ': 'a', 'ᴃ': 'B', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l',
	'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r',
	'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y',
	'ᴢ': 'z', 'ʰ': 'h', 'ʲ': 'j', 'ʳ': 'r', 'ʷ': 'w', 'ʸ': 'y',
	'ˡ': 'l', 'ˢ': 's', 'ˣ': 'x', 'ᵃ': 'a', 'ᵇ': 'b', 'ᶜ': 'c',
	'ᵈ': 'd', 'ᵉ': 'e', 'ᵍ': 'g', 'ᵏ': 'k', 'ᵐ': 'm', 'ⁿ': 'n',
	'ᵒ': 'o', 'ᵖ': 'p', 'ᵗ': 't', 'ᵘ': 'u', 'ᵛ': 'v', 'µ': 'u',
	'ᴬ': 'A', 'ᴮ': 'B', 'ᴰ': 'D', 'ᴱ': 'E', 'ᴳ': 'G', 'ᴴ': 'H', 'ᴵ': 'I', 'ᴶ': 'J', 'ᴷ': 'K', 'ᴸ': 'L', 'ᴹ': 'M', 'ᴺ': 'N', 'ᴼ': 'O', 'ᴾ': 'P', 'ᴿ': 'R', 'ᵀ': 'T', 'ᵁ': 'U', 'ⱽ': 'V', 'ᵂ': 'W',
}

// foldExtraDigit folds mathematical and circled digits
// to the ASCII digit they imitate (2026-12-26 wave-7).
func foldExtraDigit(r rune) (rune, bool) {
	switch {
	case r >= 0x1d7ce && r <= 0x1d7ff:
		return '0' + (r-0x1d7ce)%10, true
	case r >= 0x2460 && r <= 0x2468:
		return '1' + r - 0x2460, true
	case r == 0x24ea:
		return '0', true
	case r >= 0x0660 && r <= 0x0669:
		return '0' + r - 0x0660, true
	case r >= 0x06f0 && r <= 0x06f9:
		return '0' + r - 0x06f0, true
	}
	return r, false
}

// isCombiningMark reports combining diacritical marks:
// "pass\u0301word" renders as the plain word and must
// judge as it (2026-12-26 wave-7).
func isCombiningMark(r rune) bool {
	return r >= 0x0300 && r <= 0x036f ||
		r >= 0x1ab0 && r <= 0x1aff ||
		r >= 0x1dc0 && r <= 0x1dff ||
		r >= 0x20d0 && r <= 0x20ff ||
		r >= 0xfe20 && r <= 0xfe2f
}

// foldDisguiseRunes folds fullwidth, mathematical,
// circled, squared, small-cap and modifier spellings to
// ASCII and drops combining marks, so a disguised word
// judges and aggregates like the plain one.
func foldDisguiseRunes(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 0xe0020 && r <= 0xe007e {
			return r - 0xe0000 // tag ASCII spelling
		}
		if isCombiningMark(r) {
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if r == 0x3000 {
			return ' '
		}
		if folded, ok := foldExtraLetter(r); ok {
			return folded
		}
		if folded, ok := foldExtraDigit(r); ok {
			return folded
		}
		return r
	}, s)
}

// shortIDSegment reports ID-shaped path segments
// (usr_41, 42.json, -42, doc-9) that fold to {id} in a
// template instead of printing verbatim (2026-12-26
// wave-7, sibling parity).
func shortIDSegment(seg string) bool {
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	if !hasDigit {
		return false
	}
	if strings.HasPrefix(seg, "-") ||
		strings.ContainsAny(seg, "_.") && hasLetter {
		return true
	}
	return hasLetter && len(seg) >= 5
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492), frameguard parity: the punycode and
// unicode spellings of one host are one origin, while
// a homograph host stays a different origin. Bounded
// and total: malformed input reports false.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if digit < t {
				break
			}
			w *= base - t
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
}

// canonicalOriginHost folds a host for origin identity:
// punycode labels decode, IP literals canonicalise.
// Homoglyph/math-letter hosts are NOT folded to the
// Latin host they imitate (2026-12-26).
func canonicalOriginHost(host string) string {
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	return host
}

// foldHeaderName folds a recorded header name for
// matching: disguised spellings (fullwidth, math,
// homoglyph, format padding) name the same header
// (2026-12-26 wave-7).
func foldHeaderName(name string) string {
	name = foldDisguiseRunes(stripFormat(name))
	name = strings.Map(func(r rune) rune {
		if folded, ok := homoglyphLetters[r]; ok {
			return folded
		}
		return r
	}, name)
	// Underscore and dot spellings fold to the hyphen
	// spelling CGI-style stacks route on, as cachepoison
	// and methodoverride already fold them
	// (2026-12-29 lane AF second pass).
	name = strings.NewReplacer("_", "-", ".", "-").Replace(
		strings.ToLower(strings.TrimSpace(name)))
	return name
}

var homoglyphLetters = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
	// Greek lookalikes beyond the first table (2026-12-28):
	// omicron/alpha/epsilon/rho/tau/chi imitate o/a/e/p/t/x.
	'α': 'a', 'ε': 'e', 'η': 'n', 'ο': 'o', 'ρ': 'p', 'τ': 't',
	'υ': 'u', 'χ': 'x', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H',
	'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z', 'ɑ': 'a', 'ı': 'i', 'օ': 'o',
}

// headerValueSafeLocal mirrors the models read gate: a
// value carrying controls (tab aside) or invalid UTF-8
// is a log-forging payload, not a policy value.
func headerValueSafeLocal(value string) bool {
	for _, r := range value {
		if r == 0xfffd || (r < 0x20 && r != '\t') || r == 0x7f {
			return false
		}
	}
	return true
}

func hasHeaderFolded(headers []models.HeaderRecord, name string) bool {
	for _, h := range headers {
		if h.Present && foldHeaderName(h.Name) == name {
			return true
		}
	}
	return false
}

func headerValuesFolded(headers []models.HeaderRecord, name string) []string {
	out := []string{}
	for _, h := range headers {
		if h.Present && foldHeaderName(h.Name) == name &&
			h.Value != "" && headerValueSafeLocal(h.Value) {
			out = append(out, foldHeaderValue(h.Value))
		}
	}
	return out
}

func headerValueFolded(headers []models.HeaderRecord, name string) (string, bool) {
	if vs := headerValuesFolded(headers, name); len(vs) > 0 {
		return vs[0], true
	}
	return "", false
}

// firstHeaderValueFolded returns the value of the first
// present record for name, reporting false when that
// record's value was not recorded — for headers where
// only the first occurrence takes effect (HSTS), a later
// recorded value must not stand in for it (2026-12-30).
func firstHeaderValueFolded(headers []models.HeaderRecord, name string) (string, bool) {
	for _, h := range headers {
		if h.Present && foldHeaderName(h.Name) == name {
			if h.Value == "" || !headerValueSafeLocal(h.Value) {
				return "", false
			}
			return foldHeaderValue(h.Value), true
		}
	}
	return "", false
}
