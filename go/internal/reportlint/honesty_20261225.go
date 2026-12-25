package reportlint

import "strings"

// Lane H 2026-12-25: disguised identifier spellings and
// invisible-only fields.
//
// proofcontract.NormalizeRuleName folds case, padding and
// ASCII separators only, so a CONFIRMED finding carrying a
// non-confirming rule spelled with a non-breaking/em
// space, fullwidth letters, a slash/colon separator, a
// zero-width/variation-selector split, a combining mark or
// a homoglyph ("graphql\u00a0binding\u00a0mismatch",
// "ｇｒａｐｈｑｌ＿ｂｉｎｄｉｎｇ＿ｍｉｓｍａｔｃｈ",
// "graphql/binding/mismatch") passed the gate clean: it
// read as the downgrade rule to a human and bound nothing
// in the machine check (lane BD closed only the plain
// spelling). foldIdentRule is the detection view: the
// scan normaliser (fullwidth/lookalike fold, format strip,
// encoding peel) plus every remaining non-alphanumeric run
// collapsing to one underscore. Extra words stay extra
// words, so free-text rules still bind nothing.
// foldIdentRuleVariants returns the joined and
// invisible-as-separator folds: "graphql<ZWSP>binding"
// reads as the known rule under the second, a split
// inside a word under the first.
func foldIdentRuleVariants(rule string) []string {
	joined := foldIdentRule(rule)
	spaced := foldIdentRule(strings.Map(func(r rune) rune {
		if isFormatChar(r) {
			return ' '
		}
		return r
	}, rule))
	if spaced == joined {
		return []string{joined}
	}
	return []string{joined, spaced}
}

func foldIdentRule(rule string) string {
	normalised := normalizeForScan(rule)
	var b strings.Builder
	lastUnderscore := true
	for _, r := range strings.ToLower(normalised) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastUnderscore = false
		default:
			if !lastUnderscore {
				b.WriteByte('_')
				lastUnderscore = true
			}
		}
	}
	return strings.TrimRight(b.String(), "_")
}

// visibleText is what a reader sees of a field: invisible
// format characters removed, surrounding space trimmed. A
// fix recommendation (or title, endpoint, identity,
// taxonomy family) made only of zero-width characters is
// absent on the printed page; before lane H it counted as
// present and, at twenty characters, earned only a
// weak-fix warning instead of the missing-fix error.
func visibleText(s string) string {
	return strings.TrimSpace(stripFormatChars(s))
}

// foldIdentity is the comparison view of an identity
// label: fullwidth/homoglyph/format spellings of the same
// label are the same identity on the printed page, so
// "ａｌｉｃｅ" as owner and "alice" as attacker is not a
// cross-identity proof.
func foldIdentity(s string) string {
	return strings.ToLower(strings.Join(
		strings.Fields(normalizeForScan(s)), " "))
}

// classAwareWeakFix reports whether a fix recommendation
// that passed the length check still says nothing about
// the authorisation check for this finding class: "Fix it
// properly please now ok thanks" shipped clean on a
// delete finding, and a read-ownership sentence shipped
// clean on a function-level (BFLA) finding. Warning only —
// analyst wording varies — but the gate now looks.
func classAwareWeakFix(f Finding) bool {
	fix := strings.ToLower(normalizeForScan(f.FixRecommendation))
	containsAny := func(terms ...string) bool {
		for _, term := range terms {
			if strings.Contains(fix, term) {
				return true
			}
		}
		return false
	}
	ownership := []string{
		"owner", "tenant", "authoriz", "authoris",
		"access control", "permission", "scope the",
		"server-side", "server side", "deny by default",
	}
	switch actionOf(f) {
	case "function":
		return !containsAny("role", "privileg", "admin",
			"permission", "authoriz", "authoris",
			"access control", "deny by default")
	case "delete", "write", "read":
		return !containsAny(ownership...)
	default:
		return !containsAny(append(ownership,
			"role", "privileg")...)
	}
}
