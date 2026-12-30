package targetblank

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"unicode"
)

// 2026-12-26 review helpers: disguised-letter folding,
// newer secret prefixes and hand-built Detail hygiene,
// at parity with the sibling guard inventories.

// foldExtraLetter folds math-alphanumeric, circled,
// squared, parenthesised, regional-indicator, small-cap,
// modifier and letterlike spellings to the ASCII letter
// or digit they render as. Labels/methods/parameter
// names only — hosts use the IDNA fold, never this.
func foldExtraLetter(r rune) (rune, bool) {
	switch {
	case r >= 0x1d400 && r <= 0x1d6a3:
		off := (r - 0x1d400) % 52
		if off < 26 {
			return 'A' + off, true
		}
		return 'a' + off - 26, true
	case r >= 0x1d7ce && r <= 0x1d7ff:
		return '0' + (r-0x1d7ce)%10, true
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
	case r >= 0x2460 && r <= 0x2468:
		return '1' + r - 0x2460, true
	case r >= 0xff10 && r <= 0xff19:
		return '0' + r - 0xff10, true
	}
	if folded, ok := extraLetterFold[r]; ok {
		return folded, true
	}
	return r, false
}

var extraLetterFold = map[rune]rune{
	0x00b5: 'u', 0x0251: 'a', 0x0261: 'g', 0x0262: 'g',
	0x026a: 'i', 0x0274: 'n', 0x0280: 'r', 0x028f: 'y',
	0x0299: 'b', 0x029c: 'h', 0x029f: 'l', 0x02b0: 'h',
	0x02b2: 'j', 0x02b3: 'r', 0x02b7: 'w', 0x02b8: 'y',
	0x02e1: 'l', 0x02e2: 's', 0x02e3: 'x', 0x0585: 'o',
	0x0561: 'a', 0x0578: 'n', 0x057d: 'u',
	0x1d00: 'a', 0x1d04: 'c', 0x1d05: 'd', 0x1d07: 'e',
	0x1d0a: 'j', 0x1d0b: 'k', 0x1d0d: 'm', 0x1d0f: 'o',
	0x1d18: 'p', 0x1d1b: 't', 0x1d1c: 'u', 0x1d20: 'v',
	0x1d21: 'w', 0x1d22: 'z', 0x1d2c: 'A', 0x1d2e: 'B',
	0x1d30: 'D', 0x1d31: 'E', 0x1d33: 'G', 0x1d34: 'H',
	0x1d35: 'I', 0x1d36: 'J', 0x1d37: 'K', 0x1d38: 'L',
	0x1d39: 'M', 0x1d3a: 'N', 0x1d3c: 'O', 0x1d3e: 'P',
	0x1d3f: 'R', 0x1d40: 'T', 0x1d41: 'U', 0x1d42: 'W',
	0x1d43: 'a', 0x1d47: 'b', 0x1d48: 'd', 0x1d49: 'e',
	0x1d4d: 'g', 0x1d4f: 'k', 0x1d50: 'm', 0x1d52: 'o',
	0x1d56: 'p', 0x1d57: 't', 0x1d58: 'u', 0x1d65: 'v',
	0x1d9c: 'c', 0x1da0: 'f', 0x1dbb: 'z',
	0x2071: 'i', 0x207f: 'n', 0x2102: 'C', 0x210a: 'g',
	0x210b: 'H', 0x210c: 'H', 0x210d: 'H', 0x210e: 'h',
	0x2110: 'I', 0x2111: 'I', 0x2112: 'L', 0x2113: 'l',
	0x2115: 'N', 0x2119: 'P', 0x211a: 'Q', 0x211b: 'R',
	0x211c: 'R', 0x211d: 'R', 0x2124: 'Z', 0x2128: 'Z',
	0x212c: 'B', 0x212d: 'C', 0x212e: 'e', 0x212f: 'e',
	0x2130: 'E', 0x2131: 'F', 0x2133: 'M', 0x2134: 'o',
	0x2c7d: 'V', 0xa730: 'f', 0xa731: 's',
}

// foldDisguisedLetters folds extra-letter and fullwidth
// spellings and drops combining marks, so a disguised
// twin aggregates with the plain spelling.
func foldDisguisedLetters(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		if folded, ok := foldExtraLetter(r); ok {
			return folded
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if folded, ok := reviewHomoglyphs[r]; ok {
			return folded
		}
		return r
	}, s)
}

var reviewHomoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x',
	'у': 'y', 'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
	'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I',
	'Ѕ': 'S', 'Ј': 'J', 'ο': 'o', 'ν': 'v', 'κ': 'k', 'ι': 'i',
	'ω': 'w', 'ρ': 'p', 'τ': 't', 'χ': 'x', 'α': 'a', 'ε': 'e',
	'Ο': 'O', 'Ν': 'N', 'Κ': 'K', 'Ι': 'I',
}

// reviewSecretPrefixes are credential shapes the older
// prefix lists missed (2026-12-26).
var reviewSecretPrefixes = []string{
	"whsec_", "npm_", "hf_", "glpat-", "pypi-", "xoxe-",
	"ghu_", "ghs_", "ghr_", "github_pat_",
}

// reviewSecretShape reports whether s carries a newer
// secret prefix or a credential name glued to a value
// (password=…, token:…, alice:hunter2x).
func reviewSecretShape(s string) bool {
	lowered := strings.ToLower(foldDisguisedLetters(s))
	if reviewJWTShape(lowered) {
		return true
	}
	for _, prefix := range reviewSecretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, sep := range []string{"=", ":"} {
		if name, value, ok := strings.Cut(lowered, sep); ok && value != "" {
			name = strings.TrimSpace(name)
			if i := strings.LastIndexAny(name, " /\\|,;"); i >= 0 {
				name = name[i+1:]
			}
			switch name {
			case "password", "passwd", "pwd", "token", "secret",
				"apikey", "api_key", "auth", "session", "sid",
				"otp", "pin", "credential", "credentials", "bearer":
				return true
			}
			if sep == ":" && len(value) >= 6 && name != "" &&
				!strings.ContainsAny(name, ".") {
				alnum := true
				for _, r := range value {
					if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' ||
						r == '-' || r == '_') {
						alnum = false
					}
				}
				if alnum {
					return true
				}
			}
		}
	}
	return false
}

func reviewShortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// dedupeReviewStrings drops empties and duplicates,
// preserving order.
func dedupeReviewStrings(items []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, item := range items {
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

// cleanReviewStatuses dedupes, drops implausible
// statuses and sorts, for hand-built Detail entries.
func cleanReviewStatuses(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, s := range statuses {
		if s < 100 || s > 599 || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}

func clampReviewHits(hits int) int {
	if hits < 0 {
		return 0
	}
	return hits
}

// scrubReviewField redacts a hand-built Detail field
// carrying a secret shape, segment by segment.
func scrubReviewField(s string) string {
	if reviewSecretShape(s) {
		parts := strings.Split(s, "/")
		for i, part := range parts {
			if reviewSecretShape(part) {
				parts[i] = "{redacted}"
			}
		}
		return strings.Join(parts, "/")
	}
	return s
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492): punycode and unicode spellings of one
// host are one origin; a homograph host stays a
// different origin. Bounded and total.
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

// foldHostIDNA folds a host as a browser URL parser
// does: fullwidth, unicode full stops, format chars,
// punycode labels decode. Homoglyph/math hosts are
// different origins and never pool with the Latin host.
func foldHostIDNA(host string) string {
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff0e || r == 0xff61:
			return '.'
		case unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, host)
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

// reviewDisplayLabel renders an identity label: disguised
// twins fold to one identity; secret/comma/email/
// credential-pair labels redact with a distinguishing
// hash so distinct labels never merge.
func reviewDisplayLabel(label string) string {
	folded := normalizeLabel(foldDisguisedLetters(label))
	if folded == "" {
		return ""
	}
	if strings.ContainsAny(label, ",;@") || reviewSecretShape(label) ||
		len([]rune(folded)) > 128 {
		return "{redacted}~" + reviewShortHash(label)
	}
	return folded
}

// reviewDisplayMethod renders a method: disguised
// spellings fold; a credential recorded as the method
// redacts instead of printing mangled.
func reviewDisplayMethod(method string) string {
	if reviewSecretShape(method) {
		return "{redacted}"
	}
	folded := normalizeMethod(foldDisguisedLetters(method))
	if len(folded) > 16 {
		return "{redacted}"
	}
	return folded
}

// reviewTemplateSegment folds ID-suffix and secret/email
// segments the plain ID shapes miss (usr_41, doc-9,
// 42.json, -42, alice@localhost, whsec_…).
func reviewTemplateSegment(seg string) (string, bool) {
	if strings.Contains(seg, "@") || reviewSecretShape(seg) {
		return "{redacted}", true
	}
	folded := foldDisguisedLetters(seg)
	trimmed := strings.TrimPrefix(folded, "-")
	if trimmed != folded && isAllDigits(trimmed) {
		return "{id}", true
	}
	if i := strings.LastIndexAny(folded, "-_"); i > 0 &&
		isAllDigits(folded[i+1:]) {
		return "{id}", true
	}
	if i := strings.Index(folded, "."); i > 0 && isAllDigits(folded[:i]) {
		return "{id}", true
	}
	return "", false
}

// reviewJWTShape reports a JWT-shaped value
// (eyJ<header>.<payload>.<signature>, base64url
// segments) anywhere in s (wave9 BQ): a token recorded
// as an identity/library/shape must redact like the
// provider-prefixed secrets, not print.
func reviewJWTShape(s string) bool {
	lower := strings.ToLower(s)
	for at := 0; ; {
		i := strings.Index(lower[at:], "eyj")
		if i < 0 {
			return false
		}
		i += at
		at = i + 1
		rest := lower[i:]
		parts := strings.SplitN(rest, ".", 4)
		if len(parts) < 3 {
			continue
		}
		ok := len(parts[0]) >= 10 && len(parts[1]) >= 3
		sig := 0
		for sig < len(parts[2]) {
			c := parts[2][sig]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
				c == '-' || c == '_') {
				break
			}
			sig++
		}
		for _, seg := range parts[:2] {
			for j := 0; j < len(seg); j++ {
				c := seg[j]
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
					c == '-' || c == '_') {
					ok = false
				}
			}
		}
		if ok && sig >= 3 {
			return true
		}
	}
}
