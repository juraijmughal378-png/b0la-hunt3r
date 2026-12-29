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
//
// Review 2026-12-26: an ownership word with no action
// ("The owner should really fix this properly soon
// please"), a negated fix ("Do not add authorization
// checks; leave owner access as it is") and read-scope
// text on a delete finding all shipped clean. A fix must
// now name an action (scope/enforce/check/require/…)
// and the class's own check: delete/write fixes name
// the state-changing operation, function fixes the
// role/privilege gate, read fixes the ownership scope.
func classAwareWeakFix(f Finding) bool {
	// Curly apostrophes fold to straight (lane D
	// 2026-12-29): "don’t add" is the same negation.
	fix := strings.NewReplacer("’", "'", "‘", "'").
		Replace(strings.ToLower(normalizeForScan(f.FixRecommendation)))
	containsAny := func(terms ...string) bool {
		for _, term := range terms {
			if strings.Contains(fix, term) {
				return true
			}
		}
		return false
	}
	// A negated fix is worse than a generic one: it
	// instructs the client to leave the hole open.
	if containsAny("do not add", "do not enforce", "do not check",
		"do not require", "don't add", "don't enforce",
		"don't check", "don't require", "no need to",
		"not required", "leave it open", "leave the function open",
		"leave access as", "leave owner access",
		// Same instruction, other spellings (lane D
		// 2026-12-29). Verb-phrase specific so "never
		// trust the client owner id; enforce ..." and
		// "remove client-supplied owner ids" stay clean.
		"do not scope", "do not restrict", "do not validate",
		"do not implement", "do not apply", "do not verify",
		"never add", "never enforce", "never check",
		"never require", "never scope", "never restrict",
		"never implement", "never validate",
		"skip the authorization", "skip authorization",
		"skip the access control", "skip access control",
		"skip the ownership", "skip ownership",
		"remove authorization", "remove the authorization",
		"remove access control", "remove the access control",
		"remove ownership check", "remove the ownership check",
		"avoid adding", "avoid enforcing", "avoid checking",
		"avoid requiring", "avoid scoping",
		"not needed", "authorization is unnecessary",
		"checks are unnecessary", "check is unnecessary",
		"scope is unnecessary",
		"without authorization check", "without authorization checks",
		"without access control", "without ownership check") ||
		(strings.Contains(fix, "leave") &&
			containsAny("as is", "unchanged", "open to everyone")) {
		return true
	}
	action := containsAny("scope", "enforce", "check", "verify",
		"require", "restrict", "deny", "return 404", "return 403",
		"return 401", "validate", "apply", "implement", "add ",
		"mark ", "purge", "authoriz", "authoris")
	if !action {
		return true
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
	case "delete":
		if !containsAny(ownership...) {
			return true
		}
		// Explicit read-only framing with no delete
		// operation named does not fix a delete; a
		// generic scope-by-owner sentence does.
		return containsAny("read", "reads") &&
			!containsAny("delete", "deletion", "remove", "destroy")
	case "write":
		if !containsAny(ownership...) {
			return true
		}
		return containsAny("read", "reads") &&
			!containsAny("update", "write", "modify", "create",
				"transition", "mutation", "change")
	case "read":
		if !containsAny(ownership...) {
			return true
		}
		// Delete/write-only text does not fix a read.
		return containsAny("delete", "deletion") &&
			!containsAny("read", "lookup", "access", "object")
	default:
		return !containsAny(append(ownership,
			"role", "privileg")...)
	}
}
