package paymentguard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strconv"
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
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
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
	if len(seg) == 10 && seg[4] == '-' && seg[7] == '-' {
		return "", false // date route structure
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return "{id}", true
	}
	if len(seg) == 24 {
		hex := true
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				hex = false
			}
		}
		if hex {
			return "{id}", true
		}
	}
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
	shape = reviewFoldString(shape)
	if shape == "" || len(shape) > 80 || reviewContainsSecret(shape) {
		return "{redacted}"
	}
	for _, r := range shape {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune(":_>.-=/", r)) {
			return "{redacted}"
		}
	}
	return shape
}

// reviewCleanEntry scrubs every rendered field of a
// possibly hand-built entry: no secret leak, no
// negative/duplicate/bogus counts.
func reviewCleanEntry(e Entry) Entry {
	e.Method = reviewMethod(e.Method)
	e.Template = reviewScrubTemplate(e.Template)
	if e.Hits < 0 {
		e.Hits = 0
	}
	seen := map[string]bool{}
	ids := []string{}
	for _, id := range e.Identities {
		if cleaned := reviewLabel(id); cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			ids = append(ids, cleaned)
			if len(ids) == 64 {
				break
			}
		}
	}
	e.Identities = ids
	seenStatus := map[int]bool{}
	statuses := []int{}
	for _, s := range e.Statuses {
		if s >= 100 && s <= 599 && !seenStatus[s] {
			seenStatus[s] = true
			statuses = append(statuses, s)
			if len(statuses) == 64 {
				break
			}
		}
	}
	e.Statuses = statuses
	shapes := []string{}
	seenShape := map[string]bool{}
	for _, shape := range e.Shapes {
		cleaned := reviewScrubShape(shape)
		if seenShape[cleaned] {
			continue
		}
		seenShape[cleaned] = true
		shapes = append(shapes, cleaned)
		if len(shapes) == 64 {
			break
		}
	}
	e.Shapes = shapes
	return e
}

// reviewHost folds IDNA host spellings: fullwidth,
// ideographic dots, punycode. Homoglyph hosts stay
// distinct.
func reviewHost(host string) string {
	host = strings.Map(func(r rune) rune {
		switch r {
		case '。', '．', '｡':
			return '.'
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, host)
	host = strings.ToLower(strings.TrimSuffix(host, "."))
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

// reviewOriginKey scopes aggregation to one origin;
// never rendered.
func reviewOriginKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	port := strings.TrimLeft(u.Port(), "0")
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" && port == "443" || scheme == "http" && port == "80" {
		port = ""
	}
	return scheme + "|" + reviewHost(u.Hostname()) + "|" + port
}

// reviewLoopbackHost judges loopback after IDNA folding
// and WHATWG IPv4 spellings (127.1, 2130706433,
// 0x7f000001), which net.ParseIP alone misses.
func reviewLoopbackHost(host string) bool {
	host = reviewHost(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if v4, ok := reviewWHATWGIPv4(host); ok {
		host = v4
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func reviewWHATWGIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		base, digits := 10, part
		switch {
		case len(part) >= 2 && (part[:2] == "0x" || part[:2] == "0X"):
			base, digits = 16, part[2:]
		case len(part) >= 2 && part[0] == '0':
			base, digits = 8, part[1:]
		}
		if digits == "" {
			nums[i] = 0
			continue
		}
		v, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return "", false
		}
		nums[i] = v
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	addr := last
	for i := 0; i < len(nums)-1; i++ {
		addr += nums[i] << (8 * (3 - i))
	}
	return fmt.Sprintf("%d.%d.%d.%d", addr>>24&0xff, addr>>16&0xff, addr>>8&0xff, addr&0xff), true
}
