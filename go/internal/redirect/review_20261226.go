package redirect

import "strings"

// foldDisguisedLetters folds letter spellings that read as
// plain ASCII to a reviewer — mathematical alphanumeric
// (bold/italic/script/fraktur/double-struck/sans/mono),
// circled, parenthesised, small-cap, modifier and
// fullwidth forms — so a disguised method, parameter or
// field name judges/groups like the plain spelling
// (review 2026-12-26). Reserved code points inside the
// mathematical blocks keep their offset, so block
// arithmetic is exact for every allocated letter.
func foldDisguisedLetters(s string) string {
	return strings.Map(foldDisguisedRune, s)
}

func foldDisguisedRune(r rune) rune {
	switch {
	case r >= 0x1d400 && r <= 0x1d6a3:
		off := (r - 0x1d400) % 52
		if off < 26 {
			return 'A' + off
		}
		return 'a' + off - 26
	case r >= 0x1d7ce && r <= 0x1d7ff:
		return '0' + (r-0x1d7ce)%10
	case r >= 0x24b6 && r <= 0x24cf: // circled capitals
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9: // circled smalls
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5: // parenthesised smalls
		return 'a' + r - 0x249c
	case r >= 0xff01 && r <= 0xff5e: // fullwidth
		return r - 0xfee0
	case r == 0x3000:
		return ' '
	}
	if folded, ok := smallCapModifier[r]; ok {
		return folded
	}
	return r
}

// smallCapModifier maps small-cap and modifier/superscript
// letters to the letter they imitate.
var smallCapModifier = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l',
	'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ʀ': 'r', 'ꜱ': 's',
	'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
	'ᴬ': 'A', 'ᴮ': 'B', 'ᴰ': 'D', 'ᴱ': 'E', 'ᴳ': 'G', 'ᴴ': 'H',
	'ᴵ': 'I', 'ᴶ': 'J', 'ᴷ': 'K', 'ᴸ': 'L', 'ᴹ': 'M', 'ᴺ': 'N',
	'ᴼ': 'O', 'ᴾ': 'P', 'ᴿ': 'R', 'ᵀ': 'T', 'ᵁ': 'U', 'ⱽ': 'V',
	'ᵂ': 'W',
	'ᵃ': 'a', 'ᵇ': 'b', 'ᶜ': 'c', 'ᵈ': 'd', 'ᵉ': 'e', 'ᶠ': 'f',
	'ᵍ': 'g', 'ʰ': 'h', 'ⁱ': 'i', 'ʲ': 'j', 'ᵏ': 'k', 'ˡ': 'l',
	'ᵐ': 'm', 'ⁿ': 'n', 'ᵒ': 'o', 'ᵖ': 'p', 'ʳ': 'r', 'ˢ': 's',
	'ᵗ': 't', 'ᵘ': 'u', 'ᵛ': 'v', 'ʷ': 'w', 'ˣ': 'x', 'ʸ': 'y',
	'ᶻ': 'z',
}

// identityLeakShaped reports labels that are values, not
// names: an email address (dotless domains included), a
// credential pair (name=value / name:value), a
// comma-forged identity list, or a known secret prefix
// the older prefix lists missed (review 2026-12-26).
func identityLeakShaped(label string) bool {
	if strings.ContainsAny(label, "@=:,") {
		return true
	}
	lowered := strings.ToLower(label)
	for _, prefix := range []string{
		"whsec_", "npm_", "hf_", "glpat-", "pypi-",
		"dop_v1_", "shpat_", "xoxe-",
	} {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	return false
}

// clampHits keeps a hand-built entry from printing a
// negative hit count.
func clampHits(hits int) int {
	if hits < 0 {
		return 0
	}
	return hits
}

// dedupeStatuses drops duplicate statuses from a
// hand-built entry, preserving order.
func dedupeStatuses(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, status := range statuses {
		if !seen[status] {
			seen[status] = true
			out = append(out, status)
		}
	}
	return out
}

// shortIDSegment reports ID-shaped path segments
// (usr_41, 42.json, -42, doc-9) that fold to {id} in a
// template instead of printing verbatim (review
// 2026-12-26; ssrf/upload sibling rule).
func shortIDSegment(seg string) bool {
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	if !hasDigit {
		return false
	}
	if strings.HasPrefix(seg, "-") ||
		strings.ContainsAny(seg, "_.") && hasLetter {
		return true
	}
	return hasLetter && len(seg) >= 5
}
