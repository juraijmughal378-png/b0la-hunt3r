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
		if expanded, ok := foldExpansionCasePreserving(r); ok {
			out = append(out, []rune(expanded)...)
			continue
		}
		out = append(out, foldDecoratedCasePreserving(r))
	}
	return string(out)
}

// foldExpansionCasePreserving maps one rune that
// displays as a letter sequence (or a plain letter
// in another encoding) to that sequence, preserving
// case (lane F 2026-12-31): precomposed accented
// letters fold to their base exactly as their NFD
// spelling does when the combining mark drops
// (josé == jose+acute), ligatures to their letters,
// Kelvin/Angstrom signs to K/A, Roman numerals,
// subscript digits and halfwidth katakana to the
// plain spelling. Without it each such twin split
// one hole into two findings.
func foldExpansionCasePreserving(r rune) (string, bool) {
	switch {
	case r >= 0xc0 && r <= 0xc5, r == 0x212b:
		return "A", true
	case r >= 0xe0 && r <= 0xe5:
		return "a", true
	case r == 0xc6:
		return "AE", true
	case r == 0xe6:
		return "ae", true
	case r == 0xc7:
		return "C", true
	case r == 0xe7:
		return "c", true
	case r >= 0xc8 && r <= 0xcb:
		return "E", true
	case r >= 0xe8 && r <= 0xeb:
		return "e", true
	case r >= 0xcc && r <= 0xcf:
		return "I", true
	case r >= 0xec && r <= 0xef:
		return "i", true
	case r == 0xd0:
		return "D", true
	case r == 0xf0:
		return "d", true
	case r == 0xd1:
		return "N", true
	case r == 0xf1:
		return "n", true
	case r >= 0xd2 && r <= 0xd6 || r == 0xd8:
		return "O", true
	case r >= 0xf2 && r <= 0xf6 || r == 0xf8:
		return "o", true
	case r == 0x152:
		return "OE", true
	case r == 0x153:
		return "oe", true
	case r >= 0xd9 && r <= 0xdc:
		return "U", true
	case r >= 0xf9 && r <= 0xfc:
		return "u", true
	case r == 0xdd:
		return "Y", true
	case r == 0xfd || r == 0xff:
		return "y", true
	case r == 0xde:
		return "TH", true
	case r == 0xfe:
		return "th", true
	case r == 0xdf:
		return "ss", true
	case r == 0x212a:
		return "K", true
	case r >= 0x2080 && r <= 0x2089:
		return string(rune('0' + (r - 0x2080))), true
	case r >= 0x2160 && r <= 0x216b:
		return []string{"I", "II", "III", "IV", "V", "VI",
			"VII", "VIII", "IX", "X", "XI", "XII"}[r-0x2160], true
	case r >= 0x2170 && r <= 0x217b:
		return []string{"i", "ii", "iii", "iv", "v", "vi",
			"vii", "viii", "ix", "x", "xi", "xii"}[r-0x2170], true
	case r >= 0xff66 && r <= 0xff9d:
		return string([]rune("ヲァィゥェォャュョッーアイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワン")[r-0xff66]), true
	}
	switch r {
	case 0xfb00:
		return "ff", true
	case 0xfb01:
		return "fi", true
	case 0xfb02:
		return "fl", true
	case 0xfb03:
		return "ffi", true
	case 0xfb04:
		return "ffl", true
	case 0xfb05, 0xfb06:
		return "st", true
	}
	return "", false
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
