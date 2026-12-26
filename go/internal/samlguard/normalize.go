package samlguard

// Shared normalisation helpers (wave 51, sibling pattern):
// identity/method padding must not split aggregation or
// inject detail lines, browser URL spellings must not drop
// an exchange, and host spellings of one authority must
// group together.

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// cleanDetail folds control and format characters (bidi
// controls, zero-width, C1) in a recorded string so it
// cannot forge report lines or spoof reading order in a
// Detail sentence (wave10: bidi in identity/template rode
// through verbatim).
func cleanDetail(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '�'
		}
		return r
	}, value)
}

// normalizeLabel folds identity padding and lookalike
// spellings (twins aggregate), first field wins, and a
// secret/email-shaped or oversized label renders
// {redacted}~hash instead of printing (2026-12-26: a
// whsec_/email label printed verbatim, and a comma in a
// label forged a multi-identity list in Detail).
func normalizeLabel(label string) string {
	label = strings.NewReplacer(",", " ", ";", " ").Replace(label)
	label = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, foldLookalikes(label))
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = fields[0]
	if containsSecretShape(label) || strings.Contains(label, "@") ||
		utf8.RuneCountInString(label) > 64 {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
}

// containsSecretShape reports whether a label carries a
// credential shape anywhere in it.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_",
		"ghp_", "gho_", "github_pat_", "glpat-", "xoxb-",
		"xoxp-", "dop_v1_", "pypi-", "shpat_", "-----begin",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	return models.IsTokenPathSegment(s)
}

// foldLookalikes folds fullwidth, homoglyph, math-bold,
// circled and small-cap spellings to the plain letters
// they render as (2026-12-26).
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		if folded, ok := smallCapLatin[r]; ok {
			return folded
		}
		if folded, ok := foldMathCircled(r); ok {
			return folded
		}
		return r
	}, s)
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'ν': 'v', 'κ': 'k',
	'ι': 'i', 'ω': 'w', 'χ': 'x',
}

// normalizeMethod drops whitespace/control/zero-width
// characters anywhere in the method and upper-cases it, so
// "P OST" aggregates with "POST" while "GET2" stays itself.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || unicode.IsControl(r) || unicode.IsSpace(r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, foldLookalikes(method))
	return strings.ToUpper(method)
}

// browserURLSpelling rewrites a recorded URL the way a
// browser resolves it before Go parses it: tab/newline
// characters are stripped, backslashes are separators for
// http(s), and a percent-encoded host is decoded (Go's
// parser rejects escapes there outright, which would drop
// the exchange entirely).
func browserURLSpelling(raw string) string {
	raw = wsStripReplacer.Replace(raw)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http:\\\\") || strings.HasPrefix(lower, "https:\\\\") {
		raw = strings.ReplaceAll(raw, "\\", "/")
	}
	return decodePercentHost(raw)
}

func decodePercentHost(raw string) string {
	// Absolute (scheme://authority) and protocol-relative
	// (//authority) spellings alike (wave10: a RelayState
	// of //evil%2ecom parsed as no host and was missed).
	prefix := 0
	if i := strings.Index(raw, "://"); i >= 0 {
		prefix = i + 3
	} else if strings.HasPrefix(raw, "//") {
		prefix = 2
	} else {
		return raw
	}
	rest := raw[prefix:]
	end := len(rest)
	for j := 0; j < len(rest); j++ {
		if rest[j] == '/' || rest[j] == '?' || rest[j] == '#' {
			end = j
			break
		}
	}
	authority := rest[:end]
	at := strings.LastIndex(authority, "@")
	hostport := authority[at+1:]
	var decoded strings.Builder
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decoded.WriteByte(byte(n))
				j += 2
				continue
			}
		}
		// Byte-preserving: string(byte) would mojibake a
		// UTF-8 host (wave10).
		decoded.WriteByte(hostport[j])
	}
	if decoded.String() == hostport {
		return raw
	}
	return raw[:prefix] + authority[:at+1] + decoded.String() + rest[end:]
}

// parseAton parses an inet_aton IPv4 spelling (127.1,
// 2130706433, 0x7f000001, 0177.0.0.1) to its 32-bit value.
func parseAton(host string) (uint32, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return 0, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return 0, false
		}
		base := 10
		digits := part
		switch {
		case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base, digits = 8, part[1:]
		}
		v, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return 0, false
		}
		vals[i] = v
	}
	for i := 0; i < len(vals)-1; i++ {
		if vals[i] > 255 {
			return 0, false
		}
	}
	last := vals[len(vals)-1]
	limit := uint64(1) << (8 * (4 - len(vals) + 1))
	if last >= limit {
		return 0, false
	}
	var addr uint32
	for i := 0; i < len(vals)-1; i++ {
		addr |= uint32(vals[i]) << (24 - 8*i)
	}
	addr |= uint32(last)
	return addr, true
}

// isLoopbackHost reports whether a hostname (no port, no
// brackets) names loopback in any spelling browsers accept:
// localhost, *.localhost, 127/8 in dotted or inet_aton form,
// ::1 and IPv4-mapped loopback.
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		// The unspecified address (0.0.0.0 / ::) reaches
		// the local host in recorded dev traffic, like
		// loopback (wave38).
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	if addr, ok := parseAton(host); ok {
		return addr>>24 == 127
	}
	return false
}

// canonicalHostPort folds host spellings of one authority:
// case, trailing root dot, the scheme's own default port
// (only that scheme's), IPv6 literal spellings and loopback
// spellings (rendered localhost; *.localhost keeps its name).
func canonicalHostPort(scheme, host string) string {
	// Browsers IDNA-map ideographic/fullwidth dots and
	// fullwidth ASCII in a host (wave10: sp。example。com
	// read as external to sp.example.com).
	host = strings.Map(func(r rune) rune {
		switch r {
		case '。', '．', '｡':
			return '.'
		}
		if r >= '！' && r <= '～' {
			return r - 0xFEE0
		}
		return r
	}, host)
	host = strings.ToLower(strings.TrimSpace(host))
	name, port := host, ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		name, port = h, p
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		name = host[1 : len(host)-1]
	}
	name = strings.TrimSuffix(name, ".")
	if strings.Contains(name, "xn--") {
		labels := strings.Split(name, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		name = strings.Join(labels, ".")
	}
	switch {
	case isLoopbackHost(name) && !strings.HasSuffix(name, ".localhost"):
		name = "localhost"
	default:
		if ip := net.ParseIP(name); ip != nil {
			name = ip.String()
		} else if addr, ok := parseAton(name); ok &&
			(strings.Contains(name, ".") || addr >= 1<<24) {
			name = net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)).String()
		}
	}
	if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	if port != "" {
		if code, err := strconv.Atoi(port); err == nil {
			if strings.EqualFold(scheme, "https") && code == 443 ||
				strings.EqualFold(scheme, "http") && code == 80 {
				port = ""
			} else {
				port = strconv.Itoa(code)
			}
		}
	}
	if port == "" {
		return name
	}
	return name + ":" + port
}

// cleanSegment strips matrix parameters and control
// characters from one decoded path segment, so a session id
// or a decoded newline never reaches a template.
func cleanSegment(seg string) string {
	if i := strings.Index(seg, ";"); i >= 0 {
		seg = seg[:i]
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, seg)
}

// normalizeParamName folds a parameter-name spelling:
// surrounding/inner whitespace, control and format
// characters drop, and a trailing "[]" array marker
// (the PHP/Rails form convention) is stripped, so a
// padded, zero-width-joined or array-spelled
// SAMLResponse is still inventoried (wave38).
func normalizeParamName(name string) string {
	name = foldLookalikes(name)
	name = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, name)
	return strings.TrimSuffix(name, "[]")
}

// smallCapLatin folds small-cap and modifier capital
// letters to the Latin letter they imitate (2026-12-26):
// a small-cap method/header/identity rendered as the
// plain spelling but evaded judgement or split twins.
var smallCapLatin = map[rune]rune{
	'\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c', '\u1d05': 'd',
	'\u1d07': 'e', '\ua730': 'f', '\u0262': 'g', '\u029c': 'h',
	'\u026a': 'i', '\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l',
	'\u1d0d': 'm', '\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p',
	'\u0280': 'r', '\ua731': 's', '\u1d1b': 't', '\u1d1c': 'u',
	'\u1d20': 'v', '\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z',
	'\u1d2c': 'A', '\u1d2e': 'B', '\u1d30': 'D', '\u1d31': 'E',
	'\u1d33': 'G', '\u1d34': 'H', '\u1d35': 'I', '\u1d36': 'J',
	'\u1d37': 'K', '\u1d38': 'L', '\u1d39': 'M', '\u1d3a': 'N',
	'\u1d3c': 'O', '\u1d3e': 'P', '\u1d3f': 'R', '\u1d40': 'T',
	'\u1d41': 'U', '\u2c7d': 'V', '\u1d42': 'W',
}

// foldMathCircled folds mathematical alphanumeric and
// circled/parenthesised letters to the ASCII letter they
// imitate (2026-12-25, cookieprefix wave-41 parity): a
// math-bold identity twin fabricated a multi-identity
// verdict, a math-bold credential label printed readable,
// and a math-bold method/header evaded judgement.
func foldMathCircled(r rune) (rune, bool) {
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
	}
	return r, false
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492). Bounded and total: malformed input
// reports false and the label compares as spelled.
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
		d := i - oldi
		if oldi == 0 {
			d /= 700
		} else {
			d /= 2
		}
		d += d / outLen
		k := 0
		for d > (base-tmin)*tmax/2 {
			d /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*d/(d+38)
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
