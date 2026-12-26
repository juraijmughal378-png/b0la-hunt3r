package contenttypeguard

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"strconv"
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
		"whsec_", "npm_", "hf_", "pypi-", "xoxe-", "sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
		"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
		"xoxa-", "xoxr-", "xoxs-", "-----begin", "password=",
		"passwd=", "token=", "secret=", "api_key=", "apikey=",
		"access_token=", "session=", "credential=",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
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
	// Dotless forms (alice@localhost) leak the same
	// identity (wave-9 review 2026-12-26).
	at := strings.LastIndex(s, "@")
	return at > 0 && at < len(s)-1
}

// foldSegmentReview collapses ID-suffix segments
// (usr_41, doc-9, 42.json, -42); ordinary names survive.
func foldSegmentReview(seg string) string {
	if seg == "" || seg == "{id}" || seg == "{redacted}" {
		return seg
	}
	if containsSecretShape(seg) || len([]rune(seg)) > 128 {
		return "{redacted}"
	}
	base := seg
	if i := strings.LastIndex(base, "."); i > 0 {
		base = base[:i]
	}
	if isAllDigits(base) {
		return "{id}"
	}
	trimmed := strings.TrimLeft(base, "-_")
	if i := strings.LastIndexAny(trimmed, "-_"); i > 0 &&
		isAllDigits(trimmed[i+1:]) {
		return "{id}"
	}
	return models.FoldPathSegment(seg)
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
		seg = foldSegmentReview(seg)
		parts[i] = seg
	}
	return strings.Join(parts, "/")
}

// originKey scopes aggregation to one origin
// (2026-12-25 guard sample 4): the template is
// path-only, so without it the same path on different
// origins pooled hits and identities. Never rendered.
// Host folding is IDNA-only: a homoglyph host is a
// different origin, a fullwidth spelling is the same.
func originKey(raw string) string {
	page, err := url.Parse(raw)
	if err != nil || page.Host == "" {
		return ""
	}
	scheme := strings.ToLower(page.Scheme)
	host := strings.TrimRight(
		strings.ToLower(foldHostIDNA(page.Hostname())), ".")
	if decoded, err := url.PathUnescape(host); err == nil {
		host = strings.TrimRight(
			strings.ToLower(foldHostIDNA(decoded)), ".")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			host = ip4.String()
		} else {
			host = ip.String()
		}
	} else if quad, ok := atonQuad(host); ok {
		host = quad
	}
	port := strings.TrimLeft(page.Port(), "0")
	if page.Port() != "" && port == "" {
		port = "0"
	}
	if scheme == "https" && port == "443" ||
		scheme == "http" && port == "80" {
		port = ""
	}
	return scheme + "|" + host + "|" + port
}

// atonQuad expands inet_aton IPv4 spellings (127.1,
// 0x7f000001) to dotted quad for origin grouping.
func atonQuad(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return "", false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		base, digits := 10, part
		if strings.HasPrefix(digits, "0x") {
			base, digits = 16, digits[2:]
		} else if len(digits) > 1 && digits[0] == '0' {
			base = 8
		}
		if digits == "" {
			return "", false
		}
		n, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return "", false
		}
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return "", false
		}
		values[i] = n
	}
	var addr uint32
	for i, v := range values {
		if i == len(values)-1 {
			addr |= uint32(v)
		} else {
			addr |= uint32(v) << (8 * (3 - i))
		}
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16),
		byte(addr>>8), byte(addr)).String(), true
}
