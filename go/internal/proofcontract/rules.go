package proofcontract

import (
	"sort"
	"strings"
	"unicode"
)

// Known deterministic oracle rules and the verdict side
// they can decide. A known rule beside the opposite
// verdict is a relabelled pack: confirmed over
// access_refused inflates a refusal into a finding,
// refused over canary_marker_match buries one. Unknown
// rules stay free text (legacy packs name rules in
// prose) and bind nothing: a future confirming rule must
// not be blocked by a stale list, and an unknown rule
// beside CONFIRMED is the operator's record to stand
// behind.
//
// This is the single shared copy of both sets. It used
// to be hand-duplicated in packnegtest, and the copies
// drifted (2026-12-24: the binding downgrade rules were
// missing from one, then the other; systematic_refusal
// was missing from packnegtest). Consumers that
// interpret a rule name — pack validation here,
// negative-test conversion in packnegtest — must use
// IsConfirmingRule / IsNonConfirmingRule so a new rule
// is added in exactly one place.
//
// Membership is exact on the normalised name. Callers
// normalise first with NormalizeRuleName, so case,
// padding or separator spelling cannot let a known rule
// slip past the checks its exact spelling would trigger.
var (
	confirmingRules = map[string]bool{
		"canary_marker_match":            true,
		"owner_private_value_match":      true,
		"state_deleted_by_other":         true,
		"state_altered_by_other":         true,
		"function_privileged_proof":      true,
		"function_state_effect_verified": true,
	}
	nonConfirmingRules = map[string]bool{
		"access_refused": true, "no_private_data": true,
		"transport_error": true, "server_error": true,
		"redirect": true, "reflected_input": true,
		"public_access": true, "shared_baseline": true,
		"unproven_2xx": true, "empty_response": true,
		"object_without_marker": true, "cache_leak": true,
		"same_identity": true, "control_failed": true,
		"systematic_refusal": true,
		"state_unchanged":    true, "state_ambiguous": true,
		"no_canary_pre_state":             true,
		"object_binding_mismatch":         true,
		"object_binding_unbound":          true,
		"request_binding_mismatch":        true,
		"request_binding_unbound":         true,
		"graphql_binding_mismatch":        true,
		"graphql_binding_unbound":         true,
		"function_binding_mismatch":       true,
		"function_binding_unbound":        true,
		"proof_value_mismatch":            true,
		"proof_value_unbound":             true,
		"function_refused":                true,
		"function_public_access":          true,
		"function_no_privileged_proof":    true,
		"function_not_reproduced":         true,
		"function_state_already_effected": true,
		"function_state_ambiguous":        true,
		"function_served_unproven":        true,
		"function_redirect":               true,
		"function_reflected_input":        true,
		"function_server_error":           true,
		"function_transport_error":        true,
		"admin_baseline_failed":           true,
		"function_control_failed":         true,
	}
)

// NormalizeRuleName canonicalises a rule name for
// known-rule binding: case, padding and separator
// spelling (hyphen, dot, space, tab) fold to the
// canonical underscore form, so "GraphQL-Binding
// Mismatch" binds exactly like graphql_binding_mismatch
// (lane AY 2026-12-24: proofcontract folded case only,
// so separator spellings slipped the verdict/rule check
// every other surface applied). Invisible/format
// characters (zero-width space/joiner, soft hyphen,
// bidi controls, BOM), fullwidth spellings and the
// common Cyrillic/Greek lookalikes of Latin letters
// fold too (lane M 2026-12-25: "access\u200b_refused"
// and the fullwidth/Cyrillic spellings read as the
// known refusal rule to a human reviewer but slipped
// the binding, so a confirmed pack could carry a
// refusal rule in disguise). Review 2026-12-26 folded
// the next ring: variation selectors, the combining
// grapheme joiner and combining marks (invisible or
// accent-only, and not unicode.Cf, so they survived),
// enclosed/mathematical/small-cap letter spellings,
// and Unicode hyphen/dot/underscore variants. The
// length cap applies to the normalised form, never the
// raw spelling: padding a known rule with 200
// separators or format characters used to normalise to
// the too-long sentinel and bind nothing, while the
// collapsed name is exactly the known rule. Any other
// character stays, so a free-text rule can never
// normalise into a known rule name. A normalised form
// still overlong matches nothing.
func NormalizeRuleName(rule string) string {
	rule = composeHangul(strings.ToLower(strings.TrimSpace(rule)))
	var b strings.Builder
	lastUnderscore := true // also trims leading separators
	for _, r := range rule {
		if isCombiningMark(r) {
			// Accent/variation-selector only: the
			// letter it rides on is the letter a
			// reader sees ("access_refuse\u0301d",
			// "access_refused\ufe0f").
			continue
		}
		if base, ok := foldPrecomposed(r); ok {
			// Precomposed (NFC) spelling of the same
			// accented letter the combining form
			// drops the mark from.
			b.WriteString(base)
			lastUnderscore = false
			continue
		}
		r = foldRuleRune(r)
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			lastUnderscore = false
		case r == '_' || r == '-' || r == '.' || r == ' ' ||
			r == '\t' || r == '\n' || r == '\r':
			if !lastUnderscore {
				b.WriteByte('_')
				lastUnderscore = true
			}
		default:
			b.WriteRune(r)
			lastUnderscore = false
		}
	}
	normalised := strings.TrimRight(b.String(), "_")
	if len(normalised) > 128 {
		return "\x00too-long"
	}
	return normalised
}

// foldRuleRune maps one rune of a rule spelling to the
// Latin rune a reader sees: a separator for format
// characters (unicode.Cf — zero-width, soft hyphen,
// bidi, BOM: invisible in every rendering, so one can
// only be disguising a separator or padding a word,
// and separator folding binds both spellings —
// "access\u200b_refused" and "shared\u00adbaseline"
// alike), fullwidth ASCII to ASCII, enclosed and
// mathematical letter spellings to the letter they
// display, Unicode hyphen/dot/underscore variants to a
// separator, and Cyrillic/Greek lookalikes of the
// letters rule names use to those letters. Everything
// else passes through unchanged.
func foldRuleRune(r rune) rune {
	if unicode.Is(unicode.Cf, r) {
		return '_'
	}
	switch {
	case r >= 'ａ' && r <= 'ｚ': // fullwidth a-z (input already lower-cased)
		return 'a' + (r - 'ａ')
	case r >= 'Ａ' && r <= 'Ｚ': // fullwidth A-Z
		return 'a' + (r - 'Ａ')
	case r >= '０' && r <= '９': // fullwidth 0-9
		return '0' + (r - '０')
	case isSeparatorVariant(r):
		return '_'
	}
	if latin, ok := foldDecoratedLetter(r); ok {
		return latin
	}
	if latin, ok := ruleLookalikes[r]; ok {
		return latin
	}
	return r
}

// isSeparatorVariant reports whether r is a Unicode
// spelling of the hyphen/dot/underscore separators rule
// names are written with (review 2026-12-26:
// "access\u2010refused" read as the refusal rule but
// bound nothing).
func isSeparatorVariant(r rune) bool {
	switch r {
	case '＿', '－', '．', '　', // fullwidth _ - . space
		'\u2010', '\u2011', '\u2012', '\u2013', '\u2014', '\u2015', // hyphens/dashes
		'\u2212', '\ufe58', '\ufe63', // minus signs
		'\u2024', '\u00b7', '\u30fb', '\ufe52', '\u2027', // dot variants
		'\u02cd', '\u2017', '\u2054', '\ufe4d', '\ufe4e', '\ufe4f': // low lines
		return true
	}
	return false
}

// isCombiningMark reports whether r only modifies the
// letter before it (combining accents, variation
// selectors, the combining grapheme joiner): dropping
// it leaves the letter a reader sees.
func isCombiningMark(r rune) bool {
	return unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r)
}

// isIgnorableRune reports whether r is invisible in
// rendered reports: format characters, variation
// selectors and the other default-ignorable code
// points. Two labels differing only by these are the
// same label to every reader.
func isIgnorableRune(r rune) bool {
	switch {
	case unicode.Is(unicode.Cf, r):
		return true
	case r >= '\ufe00' && r <= '\ufe0f', // variation selectors
		r >= '\U000e0100' && r <= '\U000e01ef',
		r == '\u034f',                  // combining grapheme joiner
		r == '\u17b4' || r == '\u17b5', // Khmer inherent aq/aa
		r >= '\u180b' && r <= '\u180d', // Mongolian free variation selectors
		// Blank fillers render as nothing (lane I
		// 2026-12-30): a label padded with one reads
		// as the unpadded label.
		r == '\u115f' || r == '\u1160', // Hangul choseong/jungseong filler
		r == '\u2800',                  // braille pattern blank
		r == '\u3164' || r == '\uffa0', // Hangul filler, halfwidth form
		r >= '\ufff0' && r <= '\ufff8': // specials (invisible)
		return true
	}
	return false
}

// foldDecoratedLetter maps enclosed, mathematical and
// small-cap letter spellings to the ASCII letter they
// display ("ⓐccess_refused" and the mathematical
// bold spelling read as access_refused). Digits fold
// the same way. Holes in the mathematical blocks
// (letters that live in Letterlike Symbols instead)
// simply do not fold.
func foldDecoratedLetter(r rune) (rune, bool) {
	switch {
	case r >= '\u24b6' && r <= '\u24cf': // circled A-Z
		return 'a' + (r - '\u24b6'), true
	case r >= '\u24d0' && r <= '\u24e9': // circled a-z
		return 'a' + (r - '\u24d0'), true
	case r >= '\u249c' && r <= '\u24b5': // parenthesised a-z
		return 'a' + (r - '\u249c'), true
	case r >= '\U0001f130' && r <= '\U0001f149': // squared A-Z
		return 'a' + (r - '\U0001f130'), true
	case r >= '\U0001f150' && r <= '\U0001f169': // negative circled A-Z
		return 'a' + (r - '\U0001f150'), true
	case r >= '\U0001f170' && r <= '\U0001f189': // negative squared A-Z
		return 'a' + (r - '\U0001f170'), true
	case r >= '\U0001f1e6' && r <= '\U0001f1ff': // regional indicators
		return 'a' + (r - '\U0001f1e6'), true
	case r == '\u24ea': // circled zero
		return '0', true
	case r >= '\u2460' && r <= '\u2468': // circled 1-9
		return '1' + (r - '\u2460'), true
	case r >= '\u2474' && r <= '\u247c': // parenthesised 1-9
		return '1' + (r - '\u2474'), true
	case r >= '\u2488' && r <= '\u2490': // digit + full stop 1-9
		return '1' + (r - '\u2488'), true
	}
	// Mathematical alphanumeric blocks, as (A, a) starts.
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
			return 'a' + (r - block[0]), true
		}
		if r >= block[1] && r < block[1]+26 {
			return 'a' + (r - block[1]), true
		}
	}
	for _, start := range []rune{
		'\U0001d7ce', '\U0001d7d8', '\U0001d7e2',
		'\U0001d7ec', '\U0001d7f6',
	} {
		if r >= start && r < start+10 {
			return '0' + (r - start), true
		}
	}
	if latin, ok := smallCapLookalikes[r]; ok {
		return latin, true
	}
	return r, false
}

// smallCapLookalikes are the IPA/small-cap letters that
// display as a Latin capital.
var smallCapLookalikes = map[rune]rune{
	'\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c', '\u1d05': 'd',
	'\u1d07': 'e', '\ua730': 'f', '\u0262': 'g', '\u029c': 'h',
	'\u026a': 'i', '\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l',
	'\u1d0d': 'm', '\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p',
	'\u0280': 'r', '\ua731': 's', '\u1d1b': 't', '\u1d1c': 'u',
	'\u1d20': 'v', '\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z',
	'\u017f': 's', '\u0131': 'i', '\u2113': 'l',
}

// ruleLookalikes are the Cyrillic and Greek letters
// visually identical to Latin letters in common fonts.
var ruleLookalikes = map[rune]rune{
	'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p',
	'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's',
	'һ': 'h', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't',
	'в': 'b', 'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't',
	'υ': 'u', 'χ': 'x', 'ι': 'i', 'κ': 'k', 'ν': 'v',
	'є': 'e', 'ї': 'i', 'ѵ': 'v', 'ω': 'w',
	// Case-fold variants Go's ToLower leaves apart
	// (lane I 2026-12-30): final sigma is sigma, the
	// micro sign is mu, and the IPA alpha/script-g
	// display as a/g.
	'ς': 'σ', 'µ': 'μ', 'ɑ': 'a', 'ɡ': 'g',
}

// stripFormatChars removes invisible runes (format
// characters and the other default-ignorable code
// points): characters invisible in rendered reports, so
// two labels differing only by them are the same label
// to every reader.
func stripFormatChars(s string) string {
	return strings.Map(func(r rune) rune {
		if isIgnorableRune(r) {
			return -1
		}
		return r
	}, s)
}

// foldLabelText folds a label to what a reader sees:
// lower-cased, invisible/combining runes dropped,
// fullwidth/enclosed/mathematical spellings and
// Cyrillic/Greek lookalikes folded to the Latin letter
// they display. Punctuation and spacing stay, so class
// prefixes and suffix words keep their shape.
func foldLabelText(s string) string {
	var b strings.Builder
	for _, r := range composeHangul(strings.ToLower(strings.TrimSpace(s))) {
		if isIgnorableRune(r) || isCombiningMark(r) {
			continue
		}
		if base, ok := foldPrecomposed(r); ok {
			b.WriteString(base)
			continue
		}
		b.WriteRune(foldRuleRune(r))
	}
	return b.String()
}

// foldPrecomposed maps a precomposed accented letter
// (NFC) to the base letter(s) its decomposed spelling
// (NFD) folds to when the combining mark is dropped:
// "josé" and "jose\u0301" are one identity to every
// reader, but the combining-drop alone folded them to
// "josé" and "jose", so an NFC owner and an NFD
// accessed-as passed as distinct identities (lane V
// second pass, 2026-12-29). Input is already
// lower-cased. Ligatures and ß fold to the letter
// sequence they display.
func foldPrecomposed(r rune) (string, bool) {
	switch {
	case r >= 0xe0 && r <= 0xe5:
		return "a", true
	case r == 0xe6:
		return "ae", true
	case r == 0xe7:
		return "c", true
	case r >= 0xe8 && r <= 0xeb:
		return "e", true
	case r >= 0xec && r <= 0xef:
		return "i", true
	case r == 0xf0:
		return "d", true
	case r == 0xf1:
		return "n", true
	case r >= 0xf2 && r <= 0xf6 || r == 0xf8:
		return "o", true
	case r >= 0xf9 && r <= 0xfc:
		return "u", true
	case r == 0xfd || r == 0xff:
		return "y", true
	case r == 0xfe:
		return "th", true
	case r == 0xdf:
		return "ss", true
	}
	switch r {
	case 0x101, 0x103, 0x105, 0x1ce, 0x1df, 0x227, 0x1e01:
		return "a", true
	case 0x107, 0x109, 0x10b, 0x10d:
		return "c", true
	case 0x10f, 0x111:
		return "d", true
	case 0x113, 0x115, 0x117, 0x119, 0x11b, 0x1d3, 0x229:
		return "e", true
	case 0x11d, 0x11f, 0x121, 0x123, 0x1e7:
		return "g", true
	case 0x125, 0x127:
		return "h", true
	case 0x129, 0x12b, 0x12d, 0x12f, 0x131, 0x1d0:
		return "i", true
	case 0x133:
		return "ij", true
	case 0x135:
		return "j", true
	case 0x137:
		return "k", true
	case 0x13a, 0x13c, 0x13e, 0x140, 0x142:
		return "l", true
	case 0x144, 0x146, 0x148, 0x14b:
		return "n", true
	case 0x14d, 0x14f, 0x151, 0x1a1, 0x1d2, 0x22b:
		return "o", true
	case 0x153:
		return "oe", true
	case 0x155, 0x157, 0x159:
		return "r", true
	case 0x15b, 0x15d, 0x15f, 0x161:
		return "s", true
	case 0x163, 0x165, 0x167:
		return "t", true
	case 0x169, 0x16b, 0x16d, 0x16f, 0x171, 0x173, 0x1b0, 0x1d4:
		return "u", true
	case 0x175:
		return "w", true
	case 0x177:
		return "y", true
	case 0x17a, 0x17c, 0x17e:
		return "z", true
	// Greek tonos/dialytika precomposed forms.
	case 0x3ac:
		return "a", true
	case 0x3ad:
		return "\u03b5", true
	case 0x3ae:
		return "\u03b7", true
	case 0x3af, 0x390, 0x3ca:
		return "\u03b9", true
	case 0x3cc:
		return "o", true
	case 0x3cd, 0x3b0, 0x3cb:
		return "u", true
	case 0x3ce:
		return "w", true
	// Cyrillic precomposed forms.
	case 0x439, 0x45d:
		return "\u0438", true
	case 0x451, 0x450:
		return "e", true
	case 0x491:
		return "\u0433", true
	case 0x45e:
		return "y", true
	// Romanian comma below (lane BA wave7 2026-12-30):
	// ș/ț are s/t exactly as the older cedilla ş/ţ
	// already folded.
	case 0x218, 0x219:
		return "s", true
	case 0x21a, 0x21b:
		return "t", true
	}
	switch {
	// Latin Extended Additional (lane BA wave7
	// 2026-12-30): dot-below/dot-above/line-below
	// letters and the Vietnamese stacked-diacritic
	// vowels. Their decomposed spellings already
	// folded (combining marks drop); the precomposed
	// forms did not, so "nguyễn"/"nguyen" and
	// "kṛṣṇa"/"krsna" passed as distinct identities.
	// Ranges are the lower-case group for each base
	// letter (input is already lower-cased).
	case r == 0x1e01 || r >= 0x1ea1 && r <= 0x1eb7:
		return "a", true
	case r >= 0x1e03 && r <= 0x1e07:
		return "b", true
	case r == 0x1e09:
		return "c", true
	case r >= 0x1e0b && r <= 0x1e13:
		return "d", true
	case r >= 0x1e15 && r <= 0x1e1d || r >= 0x1eb9 && r <= 0x1ec7:
		return "e", true
	case r == 0x1e1f:
		return "f", true
	case r == 0x1e21:
		return "g", true
	case r >= 0x1e23 && r <= 0x1e2b || r == 0x1e96:
		return "h", true
	case r >= 0x1e2d && r <= 0x1e2f || r == 0x1ec9 || r == 0x1ecb:
		return "i", true
	case r >= 0x1e31 && r <= 0x1e35:
		return "k", true
	case r >= 0x1e37 && r <= 0x1e3d:
		return "l", true
	case r >= 0x1e3f && r <= 0x1e43:
		return "m", true
	case r >= 0x1e45 && r <= 0x1e4b:
		return "n", true
	case r >= 0x1e4d && r <= 0x1e53 || r >= 0x1ecd && r <= 0x1ee3:
		return "o", true
	case r >= 0x1e55 && r <= 0x1e57:
		return "p", true
	case r >= 0x1e59 && r <= 0x1e5f:
		return "r", true
	case r >= 0x1e61 && r <= 0x1e69 || r == 0x1e9b:
		return "s", true
	case r >= 0x1e6b && r <= 0x1e71 || r == 0x1e97:
		return "t", true
	case r >= 0x1e73 && r <= 0x1e7b || r >= 0x1ee5 && r <= 0x1ef1:
		return "u", true
	case r >= 0x1e7d && r <= 0x1e7f:
		return "v", true
	case r >= 0x1e81 && r <= 0x1e89 || r == 0x1e98:
		return "w", true
	case r >= 0x1e8b && r <= 0x1e8d:
		return "x", true
	case r == 0x1e8f || r == 0x1e99 || r >= 0x1ef3 && r <= 0x1ef9:
		return "y", true
	case r >= 0x1e91 && r <= 0x1e95:
		return "z", true
	// Superscript digits and modifier/superscript
	// letters display as the plain letter/digit
	// (lane BA wave7 2026-12-30): "user¹" is user1,
	// "ᵃˡⁱᶜᵉ" is alice.
	case r == 0x2070:
		return "0", true
	case r == 0xb9:
		return "1", true
	case r == 0xb2:
		return "2", true
	case r == 0xb3:
		return "3", true
	case r >= 0x2074 && r <= 0x2079:
		return string(rune('4' + r - 0x2074)), true
	// Circled/parenthesised/full-stop numbers >= 10
	// display as their two digits (lane BA wave7
	// 2026-12-30); the 1-9 forms already folded in
	// foldDecoratedLetter, so "user⑩" passed as
	// distinct from user10.
	case r >= 0x2469 && r <= 0x2473:
		return twoDigits(10 + int(r-0x2469)), true
	case r >= 0x247d && r <= 0x2487:
		return twoDigits(10 + int(r-0x247d)), true
	case r >= 0x2491 && r <= 0x249b:
		return twoDigits(10 + int(r-0x2491)), true
	case r >= 0x3251 && r <= 0x325f:
		return twoDigits(21 + int(r-0x3251)), true
	case r >= 0x32b1 && r <= 0x32bf:
		return twoDigits(36 + int(r-0x32b1)), true
	}
	switch r {
	case 0x1d2c, 0x1d43:
		return "a", true
	case 0x1d2e, 0x1d47:
		return "b", true
	case 0x1d9c:
		return "c", true
	case 0x1d30, 0x1d48:
		return "d", true
	case 0x1d31, 0x1d49:
		return "e", true
	case 0x1da0:
		return "f", true
	case 0x1d33, 0x1d4d:
		return "g", true
	case 0x1d34, 0x2b0:
		return "h", true
	case 0x1d35, 0x2071:
		return "i", true
	case 0x1d36, 0x2b2:
		return "j", true
	case 0x1d37, 0x1d4f:
		return "k", true
	case 0x1d38, 0x2e1:
		return "l", true
	case 0x1d39, 0x1d50:
		return "m", true
	case 0x1d3a, 0x207f:
		return "n", true
	case 0x1d3c, 0x1d52:
		return "o", true
	case 0x1d3e, 0x1d56:
		return "p", true
	case 0x1d3f, 0x2b3:
		return "r", true
	case 0x2e2:
		return "s", true
	case 0x1d40, 0x1d57:
		return "t", true
	case 0x1d41, 0x1d58:
		return "u", true
	case 0x1d5b:
		return "v", true
	case 0x1d42, 0x2b7:
		return "w", true
	case 0x2e3:
		return "x", true
	case 0x2b8:
		return "y", true
	case 0x1dbb:
		return "z", true
	// Latin ligatures display as their letter sequence
	// (lane I 2026-12-30).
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
	// Lane F 2026-12-31: subscript digits, Roman
	// numerals and halfwidth katakana display as the
	// plain spelling (user\u2081 / \u217b / \uff71) but folded
	// apart, so a self-replay under such a spelling
	// of the owner label passed as distinct.
	switch {
	case r >= 0x2080 && r <= 0x2089:
		return string(rune('0' + (r - 0x2080))), true
	case r >= 0x2170 && r <= 0x217b:
		return []string{"i", "ii", "iii", "iv", "v", "vi",
			"vii", "viii", "ix", "x", "xi", "xii"}[r-0x2170], true
	case r >= 0xff66 && r <= 0xff9d:
		return string([]rune("ヲァィゥェォャュョッーアイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワン")[r-0xff66]), true
	}
	return "", false
}

// twoDigits renders n (10-50) as its two decimal digits.
func twoDigits(n int) string {
	return string([]byte{'0' + byte(n/10), '0' + byte(n%10)})
}

// composeHangul composes Hangul jamo spellings into
// syllables (lane BA wave7 2026-12-30): a syllable and
// its conjoining-jamo spelling ("한" vs
// "\u1112\u1161\u11ab") or compatibility-jamo spelling
// ("ㅎㅏㄴ") are one identity to every reader, but
// folded apart, so a jamo-spelled self-replay passed as
// distinct. Compatibility consonants are initial
// (choseong) before a vowel and final (jongseong)
// after one; compound compatibility letters that only
// exist as finals map to the final. Archaic jamo pass
// through unchanged.
func composeHangul(s string) string {
	hangul := false
	for _, r := range s {
		if r >= 0x1100 && r <= 0x11ff ||
			r >= 0x3131 && r <= 0x3163 ||
			r >= 0xac00 && r <= 0xd7a3 {
			hangul = true
			break
		}
	}
	if !hangul {
		return s
	}
	runes := []rune(s)
	// Compatibility jamo -> conjoining jamo.
	for i, r := range runes {
		switch {
		case r >= 0x314f && r <= 0x3163: // vowels
			runes[i] = 0x1161 + (r - 0x314f)
		case r >= 0x3131 && r <= 0x314e: // consonants
			initial, hasInitial := compatInitial[r]
			final, hasFinal := compatFinal[r]
			prevVowel := i > 0 && (runes[i-1] >= 0x1161 && runes[i-1] <= 0x1175 ||
				runes[i-1] >= 0xac00 && runes[i-1] <= 0xd7a3 &&
					(runes[i-1]-0xac00)%28 == 0)
			nextVowel := i+1 < len(runes) &&
				(runes[i+1] >= 0x314f && runes[i+1] <= 0x3163 ||
					runes[i+1] >= 0x1161 && runes[i+1] <= 0x1175)
			switch {
			case hasFinal && prevVowel && !nextVowel:
				runes[i] = final
			case hasInitial:
				runes[i] = initial
			case hasFinal:
				runes[i] = final
			}
		}
	}
	// Conjoining L+V(+T), and LV syllable + T, compose
	// by the standard Hangul syllable formula.
	out := make([]rune, 0, len(runes))
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r >= 0x1100 && r <= 0x1112 && i+1 < len(runes) &&
			runes[i+1] >= 0x1161 && runes[i+1] <= 0x1175 {
			syllable := 0xac00 + ((r-0x1100)*21+(runes[i+1]-0x1161))*28
			i++
			if i+1 < len(runes) && runes[i+1] >= 0x11a8 && runes[i+1] <= 0x11c2 {
				syllable += runes[i+1] - 0x11a7
				i++
			}
			out = append(out, syllable)
			continue
		}
		if r >= 0xac00 && r <= 0xd7a3 && (r-0xac00)%28 == 0 &&
			i+1 < len(runes) && runes[i+1] >= 0x11a8 && runes[i+1] <= 0x11c2 {
			out = append(out, r+(runes[i+1]-0x11a7))
			i++
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

var compatInitial = map[rune]rune{
	0x3131: 0x1100, 0x3132: 0x1101, 0x3134: 0x1102,
	0x3137: 0x1103, 0x3138: 0x1104, 0x3139: 0x1105,
	0x3140: 0x111a, 0x3141: 0x1106, 0x3142: 0x1107,
	0x3143: 0x1108, 0x3144: 0x1121, 0x3145: 0x1109,
	0x3146: 0x110a, 0x3147: 0x110b, 0x3148: 0x110c,
	0x3149: 0x110d, 0x314a: 0x110e, 0x314b: 0x110f,
	0x314c: 0x1110, 0x314d: 0x1111, 0x314e: 0x1112,
}

var compatFinal = map[rune]rune{
	0x3131: 0x11a8, 0x3132: 0x11a9, 0x3133: 0x11aa,
	0x3134: 0x11ab, 0x3135: 0x11ac, 0x3136: 0x11ad,
	0x3137: 0x11ae, 0x3139: 0x11af, 0x313a: 0x11b0,
	0x313b: 0x11b1, 0x313c: 0x11b2, 0x313d: 0x11b3,
	0x313e: 0x11b4, 0x313f: 0x11b5, 0x3140: 0x11b6,
	0x3141: 0x11b7, 0x3142: 0x11b8, 0x3144: 0x11b9,
	0x3145: 0x11ba, 0x3146: 0x11bb, 0x3147: 0x11bc,
	0x3148: 0x11bd, 0x314a: 0x11be, 0x314b: 0x11bf,
	0x314c: 0x11c0, 0x314d: 0x11c1, 0x314e: 0x11c2,
}

// FoldIdentityLabel folds an identity label for
// distinctness checks: two labels that fold to the same
// string read as one identity to every reviewer, so a
// self-replay spelled with a lookalike, fullwidth or
// invisible-padded variant of the owner label is the
// owner identity (review 2026-12-26; lane M bound only
// the format-character spelling). Consumers that render
// or export a finding (SARIF) must use the same fold so
// the distinctness bar cannot differ by surface.
func FoldIdentityLabel(label string) string {
	return strings.TrimSpace(foldLabelText(label))
}

// hasVisibleText reports whether s carries anything a
// reader can see: an invisible-only title, identity,
// rule or remediation names nothing.
func hasVisibleText(s string) bool {
	return FoldIdentityLabel(s) != ""
}

// IsConfirmingRule reports whether the normalised rule
// name is a known rule that can decide for a finding.
func IsConfirmingRule(normalized string) bool {
	return confirmingRules[normalized]
}

// IsNonConfirmingRule reports whether the normalised
// rule name is a known rule that decides against a
// finding (refusal, downgrade, binding mismatch, ...).
// Beside a confirmed verdict it marks a contradictory
// record.
func IsNonConfirmingRule(normalized string) bool {
	return nonConfirmingRules[normalized]
}

// ConfirmingRuleNames returns the known confirming rule
// names, sorted. The slice is a copy; mutating it does
// not affect the shared set.
func ConfirmingRuleNames() []string {
	return sortedRuleNames(confirmingRules)
}

// NonConfirmingRuleNames returns the known
// non-confirming rule names, sorted. The slice is a
// copy; mutating it does not affect the shared set.
func NonConfirmingRuleNames() []string {
	return sortedRuleNames(nonConfirmingRules)
}

func sortedRuleNames(set map[string]bool) []string {
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
