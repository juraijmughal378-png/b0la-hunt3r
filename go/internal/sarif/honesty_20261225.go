package sarif

import "strings"

// Lane H 2026-12-25: SARIF honesty forcing could be
// dodged by spelling. Lane AJ forced
// isFinding/authenticatedFinding=false only when the
// cleaned rule ID matched a known analyze/signal rule
// exactly, so "BOLA-POLICY-VIOLATION",
// "BOLA.POLICY.VIOLATION", "BOLA__POLICY__VIOLATION" and
// "bola-signal-x-y" marshalled a hand-built
// isFinding=true untouched, as did any custom rule ID.
// Property-key spellings dodged it too: "IsFinding",
// "is_finding" and "is-finding" sat beside the forced
// false pair claiming true, and nested maps/lists carried
// isFinding=true verbatim. A hand-built inconclusive or
// signal result could also inflate its level to "error"
// and its kind to "pass".
//
// This package has no oracle-confirmed input type and
// normalisation stamps every run with the B0LA-HUNT3R
// driver, so no result it marshals may claim to be a
// finding or authenticated, under any rule ID: the pair
// is forced false for every result, variant spellings of
// the honesty keys are dropped at every depth (the forced
// top-level pair is the one machine-readable statement),
// known/signal rule IDs canonicalise across separator
// spellings, and their levels/kind are capped at what the
// builders emit.

// honestyPropertyKey reports whether a property key reads
// as an integrity/finding claim this package cannot make:
// isFinding, authenticatedFinding and their separator/
// case/fullwidth spellings, plus confirmed/authenticated/
// verified claim keys (manifest/signature included).
// Ordinary keys that merely contain those words
// (cleanupVerified) do not fold to a claim key.
func honestyPropertyKey(key string) bool {
	switch claimKeyFold(key) {
	case "isfinding", "authenticatedfinding", "authenticated",
		"isauthenticated", "confirmed", "isconfirmed",
		"verified", "isverified", "signatureverified",
		"manifestverified", "authenticityverified",
		"finding", "findings", "reportable",
		"oracleconfirmed", "secondrunconfirmed",
		"proofverified",
		// Glued compounds are the same claim in one
		// word (review 2026-12-28).
		"confirmedfinding", "findingconfirmed",
		"verifiedfinding":
		return true
	}
	return false
}

// canonicalHonestyRuleID folds a cleaned rule ID across
// separator spellings: a known analyze rule or a signal
// rule spelled with hyphens/dots/repeated underscores
// canonicalises to the underscore form the builders emit.
// Other rule IDs pass through unchanged.
func canonicalHonestyRuleID(id string) string {
	folded := strings.NewReplacer("-", "_", ".", "_").Replace(id)
	for strings.Contains(folded, "__") {
		folded = strings.ReplaceAll(folded, "__", "_")
	}
	switch folded {
	case RulePolicyViolation, RuleInconclusive,
		RuleExposureUndeclared, RuleExposureSensitive:
		return folded
	}
	if strings.HasPrefix(folded, "BOLA_SIGNAL_") {
		return folded
	}
	return id
}

// capHonestyLevelKind caps a known/signal result at the
// level and kind its builder emits, so a hand-built
// inconclusive/signal/exposure result cannot inflate to
// error or pass as "pass". Policy-violation keeps error.
func capHonestyLevelKind(result *Result) {
	capLevel := ""
	switch result.RuleID {
	case RuleInconclusive:
		capLevel = "note"
	case RuleExposureUndeclared, RuleExposureSensitive:
		capLevel = "warning"
	default:
		if strings.HasPrefix(result.RuleID, "BOLA_SIGNAL_") {
			capLevel = "warning"
		}
	}
	if capLevel == "" && result.RuleID != RulePolicyViolation {
		return
	}
	if capLevel != "" && levelRank(result.Level) > levelRank(capLevel) {
		result.Level = capLevel
	}
	result.Kind = "fail"
}
