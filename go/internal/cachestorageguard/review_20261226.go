package cachestorageguard

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26 honesty helpers: disguised spellings
// fold for aggregation, secret/comma/email labels redact
// with a hash suffix, ID-suffix template segments fold,
// hand-built Detail fields scrub, and aggregation scopes
// to one origin. Host canonicalisation folds only IDNA
// spellings (fullwidth, punycode); homoglyph hosts stay
// distinct hosts.

func reviewFoldRune(r rune) rune {
	switch {
	case r >= 0x0300 && r <= 0x036f:
		return -1
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c
	case r >= 0x1f130 && r <= 0x1f149:
		return 'A' + r - 0x1f130
	case r >= 0x1f170 && r <= 0x1f189:
		return 'A' + r - 0x1f170
	case r >= 0x1f1e6 && r <= 0x1f1ff:
		return 'A' + r - 0x1f1e6
	case r >= 0xff01 && r <= 0xff5e:
		return r - 0xfee0
	}
	for _, block := range []struct{ start, base rune }{
		{0x1d400, 'A'}, {0x1d41a, 'a'}, {0x1d434, 'A'},
		{0x1d44e, 'a'}, {0x1d468, 'A'}, {0x1d482, 'a'},
		{0x1d49c, 'A'}, {0x1d4b6, 'a'}, {0x1d4d0, 'A'},
		{0x1d4ea, 'a'}, {0x1d504, 'A'}, {0x1d51e, 'a'},
		{0x1d538, 'A'}, {0x1d552, 'a'}, {0x1d56c, 'A'},
		{0x1d586, 'a'}, {0x1d5a0, 'A'}, {0x1d5ba, 'a'},
		{0x1d5d4, 'A'}, {0x1d5ee, 'a'}, {0x1d608, 'A'},
		{0x1d622, 'a'}, {0x1d63c, 'A'}, {0x1d656, 'a'},
		{0x1d670, 'A'}, {0x1d68a, 'a'},
	} {
		if r >= block.start && r < block.start+26 {
			return block.base + r - block.start
		}
	}
	if folded, ok := reviewSmallCaps[r]; ok {
		return folded
	}
	if folded, ok := reviewHomoglyphs[r]; ok {
		return folded
	}
	return r
}

var reviewSmallCaps = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e',
	'ꜰ': 'f', 'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j',
	'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o',
	'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r', 'ꜱ': 's', 'ᴛ': 't',
	'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
	'ᵃ': 'a', 'ᵇ': 'b', 'ᶜ': 'c', 'ᵈ': 'd', 'ᵉ': 'e',
	'ᶠ': 'f', 'ᵍ': 'g', 'ʰ': 'h', 'ⁱ': 'i', 'ʲ': 'j',
	'ᵏ': 'k', 'ˡ': 'l', 'ᵐ': 'm', 'ⁿ': 'n', 'ᵒ': 'o',
	'ᵖ': 'p', 'ʳ': 'r', 'ˢ': 's', 'ᵗ': 't', 'ᵘ': 'u',
	'ᵛ': 'v', 'ʷ': 'w', 'ˣ': 'x', 'ʸ': 'y', 'ᶻ': 'z',
}

var reviewHomoglyphs = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p',
	'с': 'c', 'х': 'x', 'у': 'y', 'к': 'k', 'і': 'i',
	'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z', 'α': 'a', 'ε': 'e',
	'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'χ': 'x', 'ω': 'w',
}

func reviewFoldString(s string) string {
	return strings.Map(reviewFoldRune, s)
}

func reviewContainsSecret(s string) bool {
	s = reviewFoldString(s)
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_",
		"pypi-", "xoxe-", "ghp_", "gho_", "ghu_", "ghs_",
		"ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
		"xoxa-", "xoxr-", "xoxs-", "-----begin", "password=",
		"passwd=", "token=", "secret=", "api_key=", "apikey=",
		"access_token=", "otp:", "sid=",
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
		if models.IsTokenPathSegment(field) || strings.Contains(field, "@") {
			return true
		}
	}
	return false
}

func reviewRedactedHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "{redacted}~" + hex.EncodeToString(sum[:4])
}

// reviewLabel folds a label and redacts secret/comma/
// email/credential-pair or over-long shapes.
func reviewLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 ||
			r == 0x2029 || unicode.IsSpace(r) {
			return ' '
		}
		if r >= 0x200b && r <= 0x200f ||
			r >= 0x202a && r <= 0x202e || r >= 0x2060 && r <= 0x2064 ||
			r >= 0x2066 && r <= 0x2069 || r >= 0xfe00 && r <= 0xfe0f ||
			r == 0xfeff || r == 0x00ad {
			return -1
		}
		return reviewFoldRune(r)
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		label = fields[0]
	} else {
		label = ""
	}
	if label == "" {
		return ""
	}
	// Case twins are one identity (2026-12-28 review).
	label = strings.ToLower(label)
	if reviewContainsSecret(label) || len([]rune(label)) > 64 {
		return reviewRedactedHash(label)
	}
	return label
}

// reviewMethod folds a method; secret/over-long/
// non-method shapes redact whole.
func reviewMethod(method string) string {
	if reviewContainsSecret(method) {
		return "{redacted}"
	}
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return reviewFoldRune(r)
	}, method)
	method = strings.ToUpper(method)
	if len(method) > 32 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

// reviewSegment folds one template segment: secret/email
// segments redact, ID-suffix segments fold to {id}.
func reviewSegment(seg string) string {
	seg = reviewFoldString(seg)
	seg = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return -1
		}
		return r
	}, seg)
	if seg == "" {
		return seg
	}
	if len([]rune(seg)) > 128 || reviewContainsSecret(seg) {
		return "{redacted}"
	}
	if folded, ok := reviewIDSegment(seg); ok {
		return folded
	}
	return models.FoldPathSegment(seg)
}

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

// reviewScrubTemplate scrubs a (possibly hand-built)
// template segment by segment.
func reviewScrubTemplate(template string) string {
	parts := strings.Split(template, "/")
	for i, seg := range parts {
		if seg != "" {
			parts[i] = reviewSegment(seg)
		}
	}
	return strings.Join(parts, "/")
}

func reviewScrubShape(shape string) string {
	shape = strings.ToLower(reviewFoldString(shape))
	if shape == "" || len(shape) > 80 || reviewContainsSecret(shape) {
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

func reviewDedupeLabels(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		v = reviewLabel(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func reviewCleanStatuses(in []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, v := range in {
		if v < 100 || v > 599 || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func reviewClampNonNeg(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

// reviewShapes keeps allowlisted category shapes only,
// deduped; anything else redacts whole.
func reviewShapes(in []string, allowed ...string) []string {
	set := map[string]bool{}
	for _, a := range allowed {
		set[a] = true
	}
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !set[s] {
			s = "{redacted}"
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// foldHostName canonicalises a host for grouping: fullwidth and
// format spellings fold and punycode labels decode to the unicode
// host they name, so xn--mnchen-3ya.test and münchen.test are one
// origin. Homograph letters do NOT fold: a Cyrillic-е host is a
// different origin from the Latin host it imitates, and pooling
// them fabricates a shared surface (2026-12-26).
func foldHostName(host string) string {
	host = strings.Map(func(r rune) rune {
		switch {
		case r == 0x3002 || r == 0xff61:
			return '.'
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x00ad || r == 0x061c || r == 0x180e ||
			r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
			r >= 0x2060 && r <= 0x2064 || r >= 0x2066 && r <= 0x206f ||
			r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f:
			return -1
		}
		return r
	}, host)
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if decoded, ok := decodePunycodeLabel(label); ok {
			labels[i] = decoded
		}
	}
	return strings.Join(labels, ".")
}

// decodePunycodeLabel decodes one xn-- label (RFC 3492) so it
// groups with its unicode spelling. Malformed labels stay as-is.
func decodePunycodeLabel(label string) (string, bool) {
	if len(label) < 5 || !strings.EqualFold(label[:4], "xn--") {
		return label, false
	}
	input := label[4:]
	output := []rune{}
	rest := input
	if i := strings.LastIndex(input, "-"); i >= 0 {
		for _, r := range input[:i] {
			if r > 0x7f {
				return label, false
			}
			output = append(output, r)
		}
		rest = input[i+1:]
	}
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	adapt := func(delta, numPoints int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / numPoints
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}
	digit := func(c byte) (int, bool) {
		switch {
		case c >= 'a' && c <= 'z':
			return int(c - 'a'), true
		case c >= 'A' && c <= 'Z':
			return int(c - 'A'), true
		case c >= '0' && c <= '9':
			return int(c-'0') + 26, true
		}
		return 0, false
	}
	n, i, bias := 128, 0, 72
	for idx := 0; idx < len(rest); {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(rest) {
				return label, false
			}
			d, ok := digit(rest[idx])
			idx++
			if !ok {
				return label, false
			}
			i += d * w
			if i < 0 || i > 1<<30 {
				return label, false
			}
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if d < t {
				break
			}
			w *= base - t
			if w > 1<<30 {
				return label, false
			}
		}
		outLen := len(output) + 1
		bias = adapt(i-oldi, outLen, oldi == 0)
		if i/outLen > 0x10ffff-128 {
			return label, false
		}
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff {
			return label, false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return string(output), true
}

// reviewOrigin canonicalises scheme://host for grouping
// only (never rendered): fullwidth/punycode fold, trailing
// dot and default port dropped, loopback spellings folded.
// Homoglyph hosts stay distinct.
func reviewOrigin(page *url.URL) string {
	host := strings.TrimSuffix(strings.ToLower(foldHostName(page.Hostname())), ".")
	if isLoopbackHost(host) {
		host = "localhost"
	}
	scheme := strings.ToLower(page.Scheme)
	port := strings.TrimLeft(page.Port(), "0")
	if page.Port() != "" && port == "" {
		port = "0"
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}
