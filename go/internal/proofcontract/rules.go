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
	rule = strings.ToLower(strings.TrimSpace(rule))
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
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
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
	}
	return "", false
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
