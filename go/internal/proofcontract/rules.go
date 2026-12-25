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
// refusal rule in disguise). Any other character
// stays, so a free-text rule can never normalise into a
// known rule name. Overlong input normalises to a
// sentinel that matches nothing.
func NormalizeRuleName(rule string) string {
	if len(strings.TrimSpace(rule)) > 128 {
		return "\x00too-long"
	}
	rule = strings.ToLower(strings.TrimSpace(rule))
	var b strings.Builder
	lastUnderscore := true // also trims leading separators
	for _, r := range rule {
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
	return strings.TrimRight(b.String(), "_")
}

// foldRuleRune maps one rune of a rule spelling to the
// Latin rune a reader sees: a separator for format
// characters (unicode.Cf — zero-width, soft hyphen,
// bidi, BOM: invisible in every rendering, so one can
// only be disguising a separator or padding a word,
// and separator folding binds both spellings —
// "access\u200b_refused" and "shared\u00adbaseline"
// alike), fullwidth ASCII to ASCII, and Cyrillic/Greek
// lookalikes of the letters rule names use to those
// letters. Everything else passes through unchanged.
func foldRuleRune(r rune) rune {
	if unicode.Is(unicode.Cf, r) {
		return '_'
	}
	switch {
	case r >= 'ａ' && r <= 'ｚ': // fullwidth a-z (input already lower-cased)
		return 'a' + (r - 'ａ')
	case r >= '０' && r <= '９': // fullwidth 0-9
		return '0' + (r - '０')
	case r == '＿' || r == '－' || r == '．' || r == '　':
		// Fullwidth underscore/hyphen/dot/space are
		// separator spellings.
		return '_'
	}
	if latin, ok := ruleLookalikes[r]; ok {
		return latin
	}
	return r
}

// ruleLookalikes are the Cyrillic and Greek letters
// visually identical to Latin letters in common fonts.
var ruleLookalikes = map[rune]rune{
	'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p',
	'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's',
	'һ': 'h', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't',
	'в': 'b', 'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't',
	'υ': 'u', 'χ': 'x', 'ι': 'i', 'κ': 'k', 'ν': 'v',
}

// stripFormatChars removes unicode.Cf runes (zero-width,
// soft hyphen, bidi controls, BOM): characters invisible
// in rendered reports, so two labels differing only by
// them are the same label to every reader.
func stripFormatChars(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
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
