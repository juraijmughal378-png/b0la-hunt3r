package bizflow

import (
	"strconv"
	"strings"
)

// foldExtraLetter folds mathematical/circled/squared/
// small-cap/modifier letter spellings to the ASCII letter
// they imitate and drops combining marks, so a disguised
// spelling aggregates with the plain one (review
// 2026-12-26; sibling guard-lane fold set).
func foldExtraLetter(r rune) rune {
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

// atonLoopback reports whether host is an inet_aton
// loopback spelling (127.1, 2130706433, 0x7f000001,
// 0177.0.0.1) naming 127.0.0.1 (review 2026-12-26).
func atonLoopback(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	values := make([]uint64, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return false
		}
		base, digits := 10, part
		switch {
		case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base, digits = 8, part[1:]
		}
		v, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return false
		}
		values = append(values, v)
	}
	return len(values) == 1 && values[0]>>24 == 127 ||
		len(values) > 1 && values[0] == 127
}

// foldDisguised folds math/circled/small-cap/combining
// spellings to plain letters (review 2026-12-26).
func foldDisguised(s string) string {
	return strings.Map(foldExtraLetter, s)
}

var reviewSecretPrefixes = []string{
	"whsec_", "npm_", "hf_", "glpat-", "pypi-", "xoxe-",
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "gsk_", "xai-", "sg.", "shpat_",
	"shpca_", "shppa_", "shpss_", "ya29.", "dop_v1_", "doo_v1_",
	"dor_v1_", "r8_", "pplx-", "sq0atp-", "sq0csp-", "hvs.",
	"hvb.", "gocspx-", "glrt-", "xapp-", "akia", "asia", "aiza",
}

func reviewSecretShaped(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range reviewSecretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	return false
}

// reviewCredentialPair reports name=value / name:value
// labels whose name is credential vocabulary.
func reviewCredentialPair(s string) bool {
	for _, sep := range []string{"=", ":"} {
		name, value, found := strings.Cut(s, sep)
		if !found || value == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "password", "passwd", "pass", "pwd", "token",
			"secret", "auth", "apikey", "api-key", "api_key",
			"session", "sid", "otp", "pin", "credential",
			"access_token", "refresh_token", "private_key":
			return true
		}
	}
	return false
}

// reviewIDSuffixSegment reports ID-bearing segments
// (usr_41, doc-9, 42.json, -42) that must fold in a
// template instead of printing the identifier.
func reviewIDSuffixSegment(seg string) bool {
	if strings.Contains(seg, "@") {
		return true
	}
	s := strings.TrimPrefix(seg, "-")
	if s == "" {
		return false
	}
	if s != seg { // -42: signed numeric segment
		for _, r := range s {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	// 42.json / 42-v2 style: digit head with separator.
	if s[0] >= '0' && s[0] <= '9' && strings.ContainsAny(s, "._-") {
		return true
	}
	// usr_41 / doc-9 style: word head, separator, digit tail.
	for i := 1; i < len(s); i++ {
		if (s[i] == '_' || s[i] == '-') && i+1 < len(s) &&
			s[i+1] >= '0' && s[i+1] <= '9' {
			tail := s[i+1:]
			for _, r := range tail {
				if r < '0' || r > '9' {
					return false
				}
			}
			return true
		}
	}
	return false
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func dedupeInts(in []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, v := range in {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
