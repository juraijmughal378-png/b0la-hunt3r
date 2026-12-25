package report

import "strings"

// Wave4 Lane W (2026-12-25): a hand-built or hostile
// signal could disguise itself as a verdict in the
// triage report: verdict "CONFIRMED_BOLA_FINDING"
// under a loud marker, detail "authenticatedFinding:
// true isFinding=true", in a report whose banner says
// signals are not findings. prepare now neutralises
// claim spellings in module/verdict/subject/detail;
// the remediation lookup and lower-case prose
// ("fix if confirmed") are untouched. (Duplicate
// counting was checked and left alone: counts covering
// the full input is the pinned wave-53 contract, and
// Collect already collapses exact duplicates.)

// neutraliseClaimLabel folds disguised-verdict segments
// in a module/verdict label to "unverified":
// CONFIRMED_BOLA_FINDING renders
// unverified_BOLA_unverified, never a finding claim.
// Ordinary verdicts carry none of these segments.
func neutraliseClaimLabel(s string) string {
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == ' '
	})
	changed := false
	for i, part := range parts {
		switch strings.ToLower(part) {
		case "confirmed", "finding", "findings",
			"authenticated", "verified":
			parts[i] = "unverified"
			changed = true
		}
	}
	if !changed {
		return s
	}
	// Rejoin with the label's own dominant separator.
	sep := "_"
	if !strings.Contains(s, "_") && strings.Contains(s, "-") {
		sep = "-"
	} else if !strings.ContainsAny(s, "_-") &&
		strings.Contains(s, " ") {
		sep = " "
	}
	return strings.Join(parts, sep)
}

// neutraliseClaims forces claim assignments false and
// defuses a standalone all-caps CONFIRMED in rendered
// subject/detail prose, matching the SARIF honesty
// rule. Lower-case prose is untouched.
func neutraliseClaims(s string) string {
	if !strings.ContainsAny(s, "=cC") {
		return s
	}
	words := strings.Split(s, " ")
	changed := false
	claimKey := func(key string) bool {
		folded := strings.NewReplacer(
			"-", "", "_", "", ".", "").Replace(
			strings.ToLower(strings.Trim(key, "\"'([{<")))
		switch folded {
		case "isfinding", "authenticatedfinding", "confirmed",
			"isconfirmed", "authenticated", "isauthenticated",
			"verified", "isverified":
			return true
		}
		return false
	}
	for i, w := range words {
		if w == "CONFIRMED" || strings.HasPrefix(w, "CONFIRMED.") ||
			strings.HasPrefix(w, "CONFIRMED,") ||
			strings.HasPrefix(w, "CONFIRMED:") {
			words[i] = "UNVERIFIED" + w[len("CONFIRMED"):]
			changed = true
			continue
		}
		if key, value, ok := strings.Cut(w, "="); ok &&
			claimKey(key) &&
			strings.HasPrefix(strings.ToLower(value), "true") {
			words[i] = key + "=false" + value[len("true"):]
			changed = true
		}
	}
	for i := 0; i+1 < len(words); i++ {
		if strings.HasSuffix(words[i], ":") &&
			claimKey(strings.TrimSuffix(words[i], ":")) &&
			strings.HasPrefix(strings.ToLower(words[i+1]), "true") {
			words[i+1] = "false" + words[i+1][len("true"):]
			changed = true
		}
	}
	if !changed {
		return s
	}
	return strings.Join(words, " ")
}

// splitTokenShape reports whether a separator-joined
// candidate is a split token (Ab3-xY9-pQ7-…): five or
// more short parts, jointly mixed with digit weight.
// Route slugs (get-user-by-id, api-v2-users-list) have
// plain-word parts and stay.
func splitTokenShape(core string) bool {
	segments := strings.FieldsFunc(core, func(r rune) bool {
		return !(('a' <= r && r <= 'z') ||
			('A' <= r && r <= 'Z') ||
			('0' <= r && r <= '9'))
	})
	if len(segments) < 5 {
		return false
	}
	total, digits, mixed, distinct := 0, 0, 0, 0
	var seen [256]bool
	for _, segment := range segments {
		if len(segment) < 3 {
			return false
		}
		var upper, lower, segDigits bool
		for i := 0; i < len(segment); i++ {
			c := segment[i]
			if !seen[c] {
				seen[c] = true
				distinct++
			}
			switch {
			case c >= 'A' && c <= 'Z':
				upper = true
			case c >= 'a' && c <= 'z':
				lower = true
			case c >= '0' && c <= '9':
				segDigits = true
				digits++
			}
		}
		total += len(segment)
		if segDigits && (upper || lower) || upper && lower {
			mixed++
		}
	}
	return total >= 18 && mixed >= 3 && digits >= 4 &&
		distinct >= 12
}
