package report

import "strings"

// Wave-7 (2026-12-26): the 2026-12-25 claim neutraliser
// matched only plain separator segments and true-valued
// assignments, so a homoglyph/camel/glued verdict
// (CОNFIRMED_FINDING, confirmedFinding), finding=true,
// severity=critical, isFinding: yes and punct-wrapped
// (CONFIRMED) still claimed a finding in a triage report.

// foldClaimLabel folds lookalike spellings of a label to
// the ASCII a reader sees, preserving case.
func foldClaimLabel(s string) string {
	folded, _ := foldLookalikes(s)
	return folded
}

// claimSegments splits a label on separators and camel
// transitions, so confirmedFinding judges as its parts.
// Ordinary snake_case verdicts are unaffected:
// unauthenticated_admin stays one segment and never
// matches the authenticated claim segment.
func claimSegments(s string) []string {
	var parts []string
	var cur strings.Builder
	runes := []rune(s)
	flush := func() {
		if cur.Len() > 0 {
			parts = append(parts, cur.String())
			cur.Reset()
		}
	}
	for i, r := range runes {
		switch {
		case r == '_' || r == '-' || r == '.' || r == ' ':
			flush()
		case r >= 'A' && r <= 'Z' && cur.Len() > 0 &&
			i > 0 && runes[i-1] >= 'a' && runes[i-1] <= 'z':
			flush()
			cur.WriteRune(r)
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return parts
}

func isClaimSegment(part string) bool {
	switch strings.ToLower(part) {
	case "confirmed", "finding", "findings", "authenticated",
		"verified", "critical", "confirmedfinding",
		"findingconfirmed":
		return true
	}
	return false
}
