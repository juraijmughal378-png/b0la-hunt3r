package jslib

import "strings"

// Review 2026-12-26 helpers: mathematical/circled/squared/
// small-cap/modifier letter and digit spellings fold to
// the ASCII they imitate and combining marks drop, so a
// disguised spelling aggregates/judges with the plain one
// instead of evading or splitting (sibling guard-lane
// fold set). Secret-shaped labels redact whole.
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
// whsec_/npm_/pypi-/xoxe- beside the older set).
var reviewSecretPrefixes = []string{
	"whsec_", "npm_", "pypi-", "xoxe-", "xoxr-", "dop_v1_",
	"shpat_", "glpat-", "github_pat_", "ghp_", "gho_",
	"ghu_", "ghs_", "ghr_", "xoxb-", "xoxp-", "xoxa-",
	"xoxs-", "sk-", "sk_live", "rk_live", "hf_",
}

func reviewSecretShaped(s string) bool {
	lower := strings.ToLower(foldExtraLetters(s))
	for _, prefix := range reviewSecretPrefixes {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	return reviewAWSKeyShaped(lower) || reviewJWTShape(lower)
}

// reviewAWSKeyShaped reports a full-length AWS/Google
// key id (AKIA/ASIA + 16, AIza + 31) at a word start,
// length- and boundary-bound so asia-team and
// asia-pacific stay ordinary labels (lane AL wave5).
func reviewAWSKeyShaped(lower string) bool {
	for _, spec := range []struct {
		prefix string
		total  int
	}{{"akia", 20}, {"asia", 20}, {"aiza", 35}} {
		for at := 0; ; {
			i := strings.Index(lower[at:], spec.prefix)
			if i < 0 {
				break
			}
			i += at
			at = i + 1
			if i > 0 && (lower[i-1] >= 'a' && lower[i-1] <= 'z' ||
				lower[i-1] >= '0' && lower[i-1] <= '9') {
				continue
			}
			if i+spec.total > len(lower) {
				continue
			}
			ok := true
			for j := i; j < i+spec.total; j++ {
				c := lower[j]
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
					spec.prefix == "aiza" && (c == '-' || c == '_')) {
					ok = false
					break
				}
			}
			end := i + spec.total
			if ok && (end == len(lower) ||
				!(lower[end] >= 'a' && lower[end] <= 'z' ||
					lower[end] >= '0' && lower[end] <= '9')) {
				return true
			}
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

// cleanIdentityReview folds an identity label to its
// first field and redacts identifier/credential shapes:
// identities are names, never credentials, and a comma
// cannot forge a second identity in Detail's list.
func cleanIdentityReview(label string) string {
	label = foldExtraLetters(label)
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r <= 0x9f || r == ',' || r == ';' || r == '|' {
			return ' '
		}
		return r
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	id := fields[0]
	if strings.Contains(id, "@") || reviewSecretShaped(id) ||
		reviewCredentialPair(id) || len(id) > 64 {
		return "{redacted}"
	}
	return id
}

func cleanMethodReview(method string) string {
	method = foldExtraLetters(method)
	fields := strings.Fields(strings.Map(func(r rune) rune {
		if r == ',' || r == ';' || r == '|' {
			return ' '
		}
		return r
	}, method))
	if len(fields) == 0 {
		return ""
	}
	m := strings.ToUpper(fields[0])
	if reviewSecretShaped(m) || reviewCredentialPair(m) || len(m) > 32 {
		return "{redacted}"
	}
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return -1
	}, m)
}

// reviewIDShaped extends isIDShaped with the separator /
// filename ID spellings sibling modules fold (usr_41,
// 42.json, -42) plus email/secret/credential segments,
// which are values, not route structure.
func reviewIDShaped(seg string) bool {
	if strings.Contains(seg, "@") || reviewSecretShaped(seg) ||
		reviewCredentialPair(seg) {
		return true
	}
	s := strings.TrimPrefix(seg, "-")
	if s != seg && isAllDigits(s) {
		return true
	}
	if i := strings.LastIndex(s, "."); i > 0 && isAllDigits(s[:i]) {
		return true // 42.json
	}
	if i := strings.LastIndex(s, "_"); i > 0 && isAllDigits(s[i+1:]) {
		return true // usr_41
	}
	return false
}

func dedupeReview(list []string, clean func(string) string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, item := range list {
		if item = clean(item); item != "" && !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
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
