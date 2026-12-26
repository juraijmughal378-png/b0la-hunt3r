package zombieapi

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

// containsFoldExtra reports whether s contains the
// lowercase ASCII needle after extra-letter folding,
// without allocating a folded copy of a huge body.
func containsFoldExtra(s, needle string) bool {
	folded := []rune(foldExtraLetters(s))
	n := []rune(needle)
	for i := 0; i+len(n) <= len(folded); i++ {
		match := true
		for j := range n {
			c := folded[i+j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != n[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func dedupeReview(list []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, item := range list {
		item = displayField(item)
		if item != "" && !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}
