package findingstore

import "unicode"

// Wave-7 (2026-12-26): identity/class/method twins
// spelled with homoglyph, mathematical or small-cap
// letters split one hole into two findings (count
// inflation), and whsec_/sk_live_/otp shapes persisted
// at rest. Labels stay case-significant (pinned), so
// the fold preserves case: small caps display as
// capitals and fold to capitals.

var lookalikeLatin = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'Н': 'H', 'К': 'K',
	'М': 'M', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p',
	'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j',
	'ѕ': 's', 'һ': 'h', 'к': 'k', 'м': 'm', 'н': 'h',
	'т': 't', 'в': 'b', 'Α': 'A', 'Β': 'B', 'Ε': 'E',
	'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N',
	'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'α': 'a',
	'ε': 'e', 'ι': 'i', 'ο': 'o', 'ρ': 'p', 'τ': 't',
	'χ': 'x', 'κ': 'k', 'ν': 'v', 'υ': 'u', 'ω': 'w',
	'Ѕ': 'S', 'Ј': 'J', 'Һ': 'H', 'օ': 'o',
	'ᴀ': 'A', 'ʙ': 'B', 'ᴄ': 'C', 'ᴅ': 'D', 'ᴇ': 'E',
	'ꜰ': 'F', 'ɢ': 'G', 'ʜ': 'H', 'ɪ': 'I', 'ᴊ': 'J',
	'ᴋ': 'K', 'ʟ': 'L', 'ᴍ': 'M', 'ɴ': 'N', 'ᴏ': 'O',
	'ᴘ': 'P', 'ʀ': 'R', 'ꜱ': 'S', 'ᴛ': 'T', 'ᴜ': 'U',
	'ᴠ': 'V', 'ᴡ': 'W', 'ʏ': 'Y', 'ᴢ': 'Z', 'ſ': 's',
	'ı': 'i', 'ℓ': 'l',
}

// foldLookalikesCasePreserving folds decorated and
// lookalike letters to the Latin letter they display,
// dropping combining marks.
func foldLookalikesCasePreserving(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			continue
		}
		out = append(out, foldDecoratedCasePreserving(r))
	}
	return string(out)
}

func foldDecoratedCasePreserving(r rune) rune {
	switch {
	case r >= 'Ⓐ' && r <= 'Ⓩ':
		return 'A' + (r - 'Ⓐ')
	case r >= 'ⓐ' && r <= 'ⓩ':
		return 'a' + (r - 'ⓐ')
	case r >= '⒜' && r <= '⒵':
		return 'a' + (r - '⒜')
	case r >= '\U0001f130' && r <= '\U0001f149':
		return 'A' + (r - '\U0001f130')
	case r >= '\U0001f150' && r <= '\U0001f169':
		return 'A' + (r - '\U0001f150')
	case r >= '\U0001f170' && r <= '\U0001f189':
		return 'A' + (r - '\U0001f170')
	case r >= '\U0001f1e6' && r <= '\U0001f1ff':
		return 'A' + (r - '\U0001f1e6')
	}
	for _, block := range [][2]rune{
		{'\U0001d400', '\U0001d41a'}, {'\U0001d434', '\U0001d44e'},
		{'\U0001d468', '\U0001d482'}, {'\U0001d49c', '\U0001d4b6'},
		{'\U0001d4d0', '\U0001d4ea'}, {'\U0001d504', '\U0001d51e'},
		{'\U0001d538', '\U0001d552'}, {'\U0001d56c', '\U0001d586'},
		{'\U0001d5a0', '\U0001d5ba'}, {'\U0001d5d4', '\U0001d5ee'},
		{'\U0001d608', '\U0001d622'}, {'\U0001d63c', '\U0001d656'},
		{'\U0001d670', '\U0001d68a'},
	} {
		if r >= block[0] && r < block[0]+26 {
			return 'A' + (r - block[0])
		}
		if r >= block[1] && r < block[1]+26 {
			return 'a' + (r - block[1])
		}
	}
	for _, start := range []rune{
		'\U0001d7ce', '\U0001d7d8', '\U0001d7e2',
		'\U0001d7ec', '\U0001d7f6',
	} {
		if r >= start && r < start+10 {
			return '0' + (r - start)
		}
	}
	if latin, ok := lookalikeLatin[r]; ok {
		return latin
	}
	return r
}
