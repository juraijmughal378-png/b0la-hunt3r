package downloadguard

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
)

// Review 2026-12-26 helpers: mathematical/circled/squared/
// small-cap/modifier letter spellings fold to the ASCII
// they imitate and combining marks drop, so a disguised
// spelling aggregates/judges with the plain one instead
// of evading or splitting (sibling guard-lane fold set).
func foldExtraLetter(r rune) rune {
	switch {
	case r >= 0x0300 && r <= 0x036f:
		return -1
	case r >= 0xff10 && r <= 0xff19:
		return '0' + r - 0xff10
	case r >= 0xff21 && r <= 0xff3a:
		return 'A' + r - 0xff21
	case r >= 0xff41 && r <= 0xff5a:
		return 'a' + r - 0xff41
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
	case r == 0x24ea:
		return '0'
	case r >= 0x2460 && r <= 0x2468:
		return '1' + r - 0x2460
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
		{0x1d7ce, '0'}, {0x1d7d8, '0'}, {0x1d7e2, '0'},
		{0x1d7ec, '0'}, {0x1d7f6, '0'},
	} {
		n := rune(26)
		if block.base == '0' {
			n = 10
		}
		if r >= block.start && r < block.start+n {
			return block.base + r - block.start
		}
	}
	if folded, ok := smallCapLetters[r]; ok {
		return folded
	}
	return r
}

var smallCapLetters = map[rune]rune{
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

func foldExtraLetters(s string) string {
	return strings.Map(foldExtraLetter, s)
}

// reviewSecretPrefixes are credential shapes that must
// never print, bare or glued (2026-12-26 additions:
// whsec_/npm_/hf_/pypi-/xoxe- beside the older set).
var reviewSecretPrefixes = []string{
	"whsec_", "npm_", "hf_", "pypi-", "xoxe-", "xoxr-",
	"dop_v1_", "shpat_", "glpat-", "github_pat_", "ghp_",
	"gho_", "ghu_", "ghs_", "ghr_", "xoxb-", "xoxp-",
	"xoxa-", "xoxs-", "sk-", "sk_live", "rk_live",
	"akia", "asia", "aiza",
}

func reviewSecretShaped(s string) bool {
	lower := strings.ToLower(foldExtraLetters(s))
	for _, prefix := range reviewSecretPrefixes {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	return false
}

// reviewCredentialPair reports a name=value / name:value
// label whose name is credential-bearing.
func reviewCredentialPair(s string) bool {
	for _, sep := range []string{"=", ":"} {
		if i := strings.Index(s, sep); i > 0 {
			name := strings.ToLower(foldExtraLetters(s[:i]))
			name = strings.NewReplacer("-", "", "_", "", ".", "").Replace(name)
			for _, word := range []string{
				"password", "passwd", "pwd", "token", "secret",
				"apikey", "auth", "session", "otp", "credential",
				"privatekey", "signature", "bearer", "jwt",
			} {
				if name == word || strings.HasSuffix(name, word) {
					return true
				}
			}
		}
	}
	return false
}

// reviewIDSegment reports an ID-suffix or email-shaped
// path segment (usr_41, 42.json, doc-9, -42,
// alice@localhost) that is object data, not route
// structure. Ordinary version/route words (v1, GetUser,
// user-42 is an ID suffix and folds) — a segment with
// no digit and no @ never folds here.
func reviewIDSegment(seg string) bool {
	if strings.Contains(seg, "@") {
		return true
	}
	hasDigit := false
	for _, r := range seg {
		if r >= '0' && r <= '9' {
			hasDigit = true
		}
	}
	if !hasDigit {
		return false
	}
	if strings.HasPrefix(seg, "-") {
		return true
	}
	// Trailing digit run after a separator, or a
	// digit-led segment with an extension.
	last := seg[len(seg)-1]
	if last < '0' || last > '9' {
		// 42.json shape: digit-led with a dot.
		return seg[0] >= '0' && seg[0] <= '9' && strings.Contains(seg, ".")
	}
	// One separator only: a dotted service name ending
	// in Svc_1 is route structure, not an object ID.
	return strings.Count(seg, "_")+strings.Count(seg, "-") == 1 &&
		!strings.Contains(seg, ".")
}

func reviewDedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func reviewDedupeInts(in []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, n := range in {
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

func reviewClampHits(hits int) int {
	if hits < 0 {
		return 0
	}
	return hits
}

func decodePunycodeHosts(host string) string {
	if !strings.Contains(host, "xn--") {
		return host
	}
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if strings.HasPrefix(label, "xn--") {
			if decoded, ok := decodePunycodeLabel(label[4:]); ok {
				labels[i] = decoded
			}
		}
	}
	return strings.Join(labels, ".")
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

// reviewHashSuffix distinguishes redacted labels without
// printing them.
func reviewHashSuffix(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// reviewLabelShaped reports labels that must never print:
// secret shapes, credential pairs, comma-forged lists and
// email shapes (dotless included).
func reviewLabelShaped(s string) bool {
	if reviewSecretShaped(s) || reviewCredentialPair(s) ||
		strings.ContainsAny(s, ",;") {
		return true
	}
	at := strings.Index(s, "@")
	return at > 0 && at < len(s)-1
}

// reviewCleanStatuses dedupes and drops bogus statuses.
func reviewCleanStatuses(in []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, n := range in {
		if n < 100 || n > 599 || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

// reviewScrubNames redacts secret-shaped shape/sink names
// and dedupes, for hand-built entries.
func reviewScrubNames(in []string) []string {
	out := []string{}
	for _, name := range in {
		name = foldExtraLetters(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		if reviewLabelShaped(name) || len(name) > 64 {
			name = "{redacted}"
		}
		out = append(out, name)
	}
	return reviewDedupeStrings(out)
}

// reviewSegment folds ID-suffix/email/secret template
// segments; ordinary route words survive.
func reviewSegment(seg string) (string, bool) {
	folded := foldExtraLetters(seg)
	if reviewSecretShaped(folded) || reviewCredentialPair(folded) {
		return "{redacted}", true
	}
	if strings.Contains(folded, "@") {
		return "{redacted}", true
	}
	if reviewIDSegment(folded) {
		return "{id}", true
	}
	return folded, false
}

// reviewOriginKey scopes grouping to one origin (scheme,
// punycode-decoded host, port) without rendering it:
// same path on two origins never pools, homograph hosts
// stay distinct.
func reviewOriginKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	host := decodePunycodeHosts(strings.ToLower(u.Hostname()))
	return strings.ToLower(u.Scheme) + "://" + host + ":" + u.Port()
}

// reviewScrubTemplate applies segment folding to a stored
// template (hand-built entries included).
func reviewScrubTemplate(template string) string {
	parts := []string{}
	for _, seg := range strings.Split(template, "/") {
		if seg == "" {
			continue
		}
		if folded, ok := reviewSegment(seg); ok {
			parts = append(parts, folded)
		} else {
			parts = append(parts, folded)
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// reviewDetailIDs normalises/dedupes identity labels.
func reviewDetailIDs(in []string) string {
	ids := []string{}
	for _, id := range in {
		if label := normalizeLabel(id); label != "" {
			ids = append(ids, label)
		}
	}
	return strings.Join(reviewDedupeStrings(ids), ", ")
}
