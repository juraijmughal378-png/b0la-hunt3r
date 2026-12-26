package authasym

import "strings"

// Wave-9 (2026-12-26) extra-letter folding: math alphanumeric,
// circled/parenthesised/squared/regional letters, small caps and
// modifier letters render as the ASCII letter they imitate, and
// combining marks ride on a base letter without changing the word
// a folding framework routes on. None of these folded before, so
// a disguised segment/method/identity/field evaded judgement or
// split aggregation.
var smallCapFold = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l',
	'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r',
	'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y',
	'ᴢ': 'z', 'ᵃ': 'a', 'ᵇ': 'b', 'ᶜ': 'c', 'ᵈ': 'd', 'ᵉ': 'e',
	'ᶠ': 'f', 'ᵍ': 'g', 'ʰ': 'h', 'ⁱ': 'i', 'ʲ': 'j', 'ᵏ': 'k',
	'ˡ': 'l', 'ᵐ': 'm', 'ⁿ': 'n', 'ᵒ': 'o', 'ᵖ': 'p', 'ʳ': 'r',
	'ˢ': 's', 'ᵗ': 't', 'ᵘ': 'u', 'ᵛ': 'v', 'ʷ': 'w', 'ˣ': 'x',
	'ʸ': 'y', 'ᶻ': 'z', 'ᴬ': 'A', 'ᴮ': 'B', 'ᴰ': 'D', 'ᴱ': 'E',
	'ᴳ': 'G', 'ᴴ': 'H', 'ᴵ': 'I', 'ᴶ': 'J', 'ᴷ': 'K', 'ᴸ': 'L',
	'ᴹ': 'M', 'ᴺ': 'N', 'ᴼ': 'O', 'ᴾ': 'P', 'ᴿ': 'R', 'ᵀ': 'T',
	'ᵁ': 'U', 'ⱽ': 'V', 'ᵂ': 'W', 'օ': 'o',
}

// extraFoldRune folds one extra-letter rune; combining marks
// fold to -1 (dropped). ok=false leaves the rune alone.
func extraFoldRune(r rune) (rune, bool) {
	switch {
	case r >= 0x0300 && r <= 0x036f || r >= 0x1ab0 && r <= 0x1aff ||
		r >= 0x1dc0 && r <= 0x1dff || r >= 0x20d0 && r <= 0x20ff ||
		r >= 0xfe20 && r <= 0xfe2f:
		return -1, true
	case r >= 0x24b6 && r <= 0x24cf: // circled A-Z
		return 'A' + (r - 0x24b6), true
	case r >= 0x24d0 && r <= 0x24e9: // circled a-z
		return 'a' + (r - 0x24d0), true
	case r >= 0x249c && r <= 0x24b5: // parenthesised a-z
		return 'a' + (r - 0x249c), true
	case r >= 0x1f130 && r <= 0x1f149: // squared A-Z
		return 'A' + (r - 0x1f130), true
	case r >= 0x1f150 && r <= 0x1f169: // negative squared A-Z
		return 'A' + (r - 0x1f150), true
	case r >= 0x1f170 && r <= 0x1f189: // negative circled A-Z
		return 'A' + (r - 0x1f170), true
	case r >= 0x1f1e6 && r <= 0x1f1ff: // regional indicators
		return 'A' + (r - 0x1f1e6), true
	case r >= 0x2460 && r <= 0x2468: // circled 1-9
		return '1' + (r - 0x2460), true
	case r == 0x24ea:
		return '0', true
	}
	for _, start := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0, 0x1d504,
		0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4, 0x1d608, 0x1d63c,
		0x1d670,
	} {
		if r >= start && r < start+52 {
			if r < start+26 {
				return 'A' + (r - start), true
			}
			return 'a' + (r - start - 26), true
		}
	}
	for _, start := range []rune{0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6} {
		if r >= start && r < start+10 {
			return '0' + (r - start), true
		}
	}
	if folded, ok := smallCapFold[r]; ok {
		return folded, true
	}
	return r, false
}

var ligatureFold = strings.NewReplacer(
	"ﬀ", "ff", "ﬁ", "fi", "ﬂ", "fl", "ﬃ", "ffi", "ﬄ", "ffl",
	"ﬅ", "st", "ﬆ", "st",
)

// foldExtraLetters folds extra-letter spellings (see above) and
// ligatures, leaving everything else untouched.
func foldExtraLetters(s string) string {
	s = ligatureFold.Replace(s)
	return strings.Map(func(r rune) rune {
		if folded, ok := extraFoldRune(r); ok {
			return folded
		}
		return r
	}, s)
}

// idSuffixSegment reports ID-suffix segment spellings
// (usr_41, doc-9, -42) that carry a concrete identifier.
func idSuffixSegment(seg string) bool {
	i := strings.LastIndexAny(seg, "-_")
	if i < 0 {
		return false
	}
	head, tail := seg[:i], seg[i+1:]
	if tail == "" {
		return false
	}
	for _, r := range tail {
		if r < '0' || r > '9' {
			return false
		}
	}
	if head == "" {
		return true
	}
	if len(head) > 12 {
		return false
	}
	for _, r := range head {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// credentialPairValue reports name=value / name:value
// spellings whose name is credential-shaped; the value
// half must never print (2026-12-26).
func credentialPairValue(s string) bool {
	for _, sep := range []string{"=", ":"} {
		name, _, found := strings.Cut(s, sep)
		if !found || name == "" {
			continue
		}
		lowered := strings.ToLower(name)
		for _, word := range []string{
			"password", "passwd", "secret", "token", "apikey",
			"api_key", "credential", "auth", "session", "cookie",
			"private", "user", "username", "root", "pwd",
		} {
			if strings.Contains(lowered, word) {
				return true
			}
		}
	}
	return false
}
