package formtransport

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// foldDisguisedRune folds mathematical alphanumeric,
// circled/parenthesised and letterlike/small-cap letters
// to the ASCII letter they render as (2026-12-25 guard
// sample 4). Identity/method/template labels only: a
// disguised host is a different host a browser resolves,
// so host canonicalisation must not use this fold.
func foldDisguisedRune(r rune) rune {
	switch {
	case r >= 0x1d400 && r < 0x1d6a4: // math A-Z/a-z blocks of 52
		off := (r - 0x1d400) % 52
		if off < 26 {
			return 'A' + off
		}
		return 'a' + off - 26
	case r >= 0x1d7ce && r < 0x1d800: // math digit blocks of 10
		return '0' + (r-0x1d7ce)%10
	case r >= 0x24b6 && r <= 0x24cf: // circled capitals
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9: // circled smalls
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5: // parenthesised smalls
		return 'a' + r - 0x249c
	case r >= 0x2460 && r <= 0x2468: // circled digits 1-9
		return '1' + r - 0x2460
	case r >= 0x2474 && r <= 0x247c: // parenthesised digits 1-9
		return '1' + r - 0x2474
	case r == 0x24ea:
		return '0'
	}
	switch r {
	case '\u2102', '\u210d', '\u2115', '\u2119', '\u211a', '\u211d', '\u2124':
		return map[rune]rune{'\u2102': 'C', '\u210d': 'H', '\u2115': 'N',
			'\u2119': 'P', '\u211a': 'Q', '\u211d': 'R', '\u2124': 'Z'}[r]
	case '\u212c', '\u2130', '\u2131', '\u210b', '\u2110', '\u2112',
		'\u2133', '\u211b', '\u212d', '\u210c', '\u2111', '\u211c', '\u2128':
		return map[rune]rune{'\u212c': 'B', '\u2130': 'E', '\u2131': 'F',
			'\u210b': 'H', '\u2110': 'I', '\u2112': 'L', '\u2133': 'M',
			'\u211b': 'R', '\u212d': 'C', '\u210c': 'H', '\u2111': 'I',
			'\u211c': 'R', '\u2128': 'Z'}[r]
	case '\u212f', '\u210a', '\u2134', '\u210e', '\u2113':
		return map[rune]rune{'\u212f': 'e', '\u210a': 'g', '\u2134': 'o',
			'\u210e': 'h', '\u2113': 'l'}[r]
	case '\u1d00', '\u0299', '\u1d04', '\u1d05', '\u1d07', '\u0262',
		'\u029c', '\u026a', '\u1d0a', '\u1d0b', '\u029f', '\u1d0d',
		'\u0274', '\u1d0f', '\u1d18', '\u0280', '\ua731', '\u1d1b',
		'\u1d1c', '\u1d20', '\u1d21', '\u028f', '\u1d22', '\u0251',
		'\u0261', '\u00b5', '\u0585':
		return map[rune]rune{
			'\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c', '\u1d05': 'd',
			'\u1d07': 'e', '\u0262': 'g', '\u029c': 'h', '\u026a': 'i',
			'\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l', '\u1d0d': 'm',
			'\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p', '\u0280': 'r',
			'\ua731': 's', '\u1d1b': 't', '\u1d1c': 'u', '\u1d20': 'v',
			'\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z', '\u0251': 'a',
			'\u0261': 'g', '\u00b5': 'u', '\u0585': 'o'}[r]
	}
	return r
}

func foldDisguisedString(s string) string {
	return strings.Map(foldDisguisedRune, s)
}

// signalOnlyDetail guarantees every rendered verdict —
// loud or quiet — is worded as a signal, not a finding
// (2026-12-25 guard sample 4).
func signalOnlyDetail(detail string) string {
	if strings.Contains(detail, "signal only") {
		return detail
	}
	return detail + " \u2014 signal only: inventory, not a confirmed finding"
}

var labelHomoglyphs = map[rune]rune{
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M',
	'\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T',
	'\u0425': 'X', '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
	'\u0441': 'c', '\u0445': 'x', '\u0443': 'y', '\u043a': 'k', '\u0456': 'i',
	'\u0455': 's', '\u0458': 'j', '\u04bb': 'h',
	'\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H', '\u0399': 'I',
	'\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O', '\u03a1': 'P',
	'\u03a4': 'T', '\u03a7': 'X', '\u0396': 'Z', '\u03b1': 'a', '\u03b5': 'e',
	'\u03b9': 'i', '\u03ba': 'k', '\u03bd': 'v', '\u03bf': 'o', '\u03c1': 'p',
	'\u03c4': 't', '\u03c7': 'x', '\u03c9': 'w',
}

// foldLabelRune folds every disguised spelling of a
// label letter: fullwidth, math/circled and homoglyphs.
func foldLabelRune(r rune) rune {
	if r >= '\uff01' && r <= '\uff5e' {
		return r - 0xfee0
	}
	if folded, ok := labelHomoglyphs[r]; ok {
		return folded
	}
	return foldDisguisedRune(r)
}

func foldLabelString(s string) string {
	return strings.Map(foldLabelRune, s)
}

// foldHostIDNA folds only the spellings a browser's IDNA
// mapping folds in a host: fullwidth letters and
// ideographic full stops. Homoglyph/math/circled hosts
// stay distinct hosts.
func foldHostIDNA(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\u3002', '\uff0e', '\uff61':
			return '.'
		}
		if r >= '\uff01' && r <= '\uff5e' {
			return r - 0xfee0
		}
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// containsSecretShape reports credential/email/token
// shapes in a label, method, template segment or shape,
// judged after disguise folding so a math-letter secret
// is still a secret (2026-12-25 guard sample 4).
func containsSecretShape(s string) bool {
	s = foldLabelString(s)
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_",
		"pypi-", "xoxe-", "ghp_", "gho_", "ghu_",
		"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
		"xoxa-", "xoxr-", "xoxs-", "-----begin", "password=",
		"passwd=", "token=", "secret=", "api_key=", "apikey=",
		"access_token=", "session=", "credential=",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if strings.ContainsAny(s, ",;") {
		return true
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\\|,;`, r)
	}) {
		if models.IsTokenPathSegment(field) || isEmailShaped(field) {
			return true
		}
	}
	return false
}

func isEmailShaped(s string) bool {
	// Dotless hosts count too (alice@localhost).
	return strings.Contains(s, "@")
}

// reviewIDSegment folds ID-suffix segments (usr_41,
// 42.json, doc-9) to {id} (review 2026-12-26).
func reviewIDSegment(seg string) (string, bool) {
	base, ext := seg, ""
	if i := strings.LastIndex(seg, "."); i > 0 {
		base, ext = seg[:i], seg[i:]
	}
	isDigits := func(s string) bool {
		if s == "" {
			return false
		}
		for _, r := range s {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	if isDigits(base) {
		return "{id}" + ext, true
	}
	for _, sep := range []string{"_", "-"} {
		if i := strings.LastIndex(base, sep); i >= 0 &&
			isDigits(base[i+1:]) {
			return "{id}" + ext, true
		}
	}
	return "", false
}

func redactedHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "{redacted}~" + hex.EncodeToString(sum[:4])
}

// scrubShape renders a recorded shape safely: internal
// shapes are a small alphabet; anything else (a secret
// riding in a hand-built entry) redacts whole.
func scrubShape(shape string) string {
	shape = strings.ToLower(foldLabelString(shape))
	if shape == "" || len(shape) > 80 || containsSecretShape(shape) {
		return "{redacted}"
	}
	for _, r := range shape {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' ||
			strings.ContainsRune(":_>.-", r)) {
			return "{redacted}"
		}
	}
	return shape
}

// scrubTemplateDetail scrubs a (possibly hand-built)
// template segment by segment for Detail().
func scrubTemplateDetail(template string) string {
	parts := strings.Split(template, "/")
	for i, seg := range parts {
		seg = foldLabelString(seg)
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, seg)
		if len([]rune(seg)) > 128 || containsSecretShape(seg) {
			seg = "{redacted}"
		} else if folded, ok := reviewIDSegment(seg); ok {
			seg = folded
		} else {
			seg = models.FoldPathSegment(seg)
		}
		parts[i] = seg
	}
	return strings.Join(parts, "/")
}

// originKey scopes aggregation to one origin
// (2026-12-25 guard sample 4): the template is
// path-only, so without it the same path on different
// origins pooled hits and identities. Never rendered.
func originKey(raw string) string {
	page, err := url.Parse(raw)
	if err != nil || page.Host == "" {
		return ""
	}
	scheme := strings.ToLower(page.Scheme)
	port := effectivePort(page)
	if scheme == "https" && port == "443" ||
		scheme == "http" && port == "80" {
		port = ""
	}
	return scheme + "|" + canonicalHostname(page.Hostname()) + "|" + port
}

// Punycode host decoding (review 2026-12-26): a
// punycode spelling and its unicode spelling are one
// origin; without decoding the pair fabricates
// cross-origin.
// reviewDecodePunycode decodes one xn-- label body
// (RFC 3492), bounded and total.
func reviewDecodePunycode(input string) (string, bool) {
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

func decodePunycodeHosts(host string) string {
	if !strings.Contains(host, "xn--") {
		return host
	}
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if strings.HasPrefix(label, "xn--") {
			if decoded, ok := reviewDecodePunycode(label[4:]); ok {
				labels[i] = decoded
			}
		}
	}
	return strings.Join(labels, ".")
}
