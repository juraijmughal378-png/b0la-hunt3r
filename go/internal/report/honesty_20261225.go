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
	// Judge the lookalike-folded spelling, but only
	// replace the label when a claim segment is present:
	// ordinary non-Latin labels are never mangled.
	folded := foldClaimLabel(s)
	parts := claimSegments(folded)
	hasClaim := false
	for _, part := range parts {
		if isClaimSegment(part) {
			hasClaim = true
		}
	}
	if !hasClaim {
		return s
	}
	s = folded
	changed := false
	for i, part := range parts {
		if isClaimSegment(part) {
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
			"verified", "isverified", "finding", "reportable",
			"oracleconfirmed", "severity":
			return true
		}
		return false
	}
	// claimValue is a value that asserts the claim:
	// true/yes/1, or a severity grade.
	claimValue := func(value string) (string, bool) {
		lower := strings.ToLower(value)
		for _, v := range []string{"true", "yes", "critical", "high"} {
			if strings.HasPrefix(lower, v) {
				return v, true
			}
		}
		if strings.HasPrefix(lower, "1") &&
			(len(lower) == 1 || !isWordRune(rune(lower[1]))) {
			return "1", true
		}
		return "", false
	}
	for i, w := range words {
		// Standalone all-caps claim, punct-wrapped or not:
		// (CONFIRMED), CONFIRMED!, **CONFIRMED**.
		core := strings.Trim(foldClaimLabel(w), "()[]{}<>\"'.,:;!*")
		if core == "CONFIRMED" || core == "CRITICAL" {
			words[i] = strings.Replace(w, core, "UNVERIFIED", 1)
			changed = true
			continue
		}
		if key, value, ok := strings.Cut(w, "="); ok && claimKey(key) {
			if v, yes := claimValue(value); yes {
				words[i] = key + "=false" + value[len(v):]
				changed = true
			}
		}
		// Colon-attached form ("severity:critical") is
		// the same assignment (review 2026-12-29).
		if key, value, ok := strings.Cut(w, ":"); ok && claimKey(key) {
			if v, yes := claimValue(value); yes {
				words[i] = key + ":false" + value[len(v):]
				changed = true
			}
		}
	}
	for i := 0; i+1 < len(words); i++ {
		if strings.HasSuffix(words[i], ":") &&
			claimKey(strings.TrimSuffix(words[i], ":")) {
			if v, yes := claimValue(words[i+1]); yes {
				words[i+1] = "false" + words[i+1][len(v):]
				changed = true
			}
		}
		// Spaced equals forms ("isFinding = true",
		// "isFinding= true", "isFinding =true") are the
		// same assignment with padding (review
		// 2026-12-29).
		if claimKey(words[i]) {
			if words[i+1] == "=" && i+2 < len(words) {
				if v, yes := claimValue(words[i+2]); yes {
					words[i+2] = "false" + words[i+2][len(v):]
					changed = true
				}
			} else if strings.HasPrefix(words[i+1], "=") {
				if v, yes := claimValue(words[i+1][1:]); yes {
					words[i+1] = "=false" + words[i+1][1+len(v):]
					changed = true
				}
			}
		}
		if strings.HasSuffix(words[i], "=") &&
			claimKey(strings.TrimSuffix(words[i], "=")) {
			if v, yes := claimValue(words[i+1]); yes {
				words[i+1] = "false" + words[i+1][len(v):]
				changed = true
			}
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
