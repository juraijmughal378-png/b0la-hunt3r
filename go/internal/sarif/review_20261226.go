package sarif

import "strings"

// Wave-7 (2026-12-26): honesty forcing dodged by
// lookalike property keys (𝐢𝐬𝐅𝐢𝐧𝐝𝐢𝐧𝐠), claim keys
// outside the 2026-12-25 set (finding/reportable/
// oracleConfirmed), claim values (severity=critical,
// verdict=CONFIRMED), claim text in messages, and a
// custom CONFIRMED_BOLA_FINDING rule ID at error level.

// claimKeyFold folds a property key to the ASCII a
// reader sees, separators stripped, lower-cased.
func claimKeyFold(key string) string {
	folded, _ := foldLookalikes(foldRunes(key))
	var b strings.Builder
	for _, r := range folded {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return strings.ToLower(b.String())
}

// claimPropertyValue reports whether a property pair
// asserts a finding/severity this package cannot make:
// severity/confidence/verdict/status carrying a
// critical/confirmed/finding value, in any spelling.
func claimPropertyValue(key string, value any) bool {
	switch claimKeyFold(key) {
	case "severity", "confidence", "verdict", "status":
	default:
		return false
	}
	s, ok := value.(string)
	if !ok {
		return false
	}
	switch claimKeyFold(s) {
	case "critical", "confirmed", "finding", "confirmedfinding":
		return true
	}
	return false
}

// neutraliseClaimText defuses standalone all-caps claim
// words and claim assignments in rendered message/detail
// prose, matching the report rule. Lower-case prose
// ("becomes a finding only when the oracle confirms")
// is untouched.
func neutraliseClaimText(s string) string {
	if !strings.ContainsAny(s, "=cC") {
		return s
	}
	words := strings.Split(s, " ")
	changed := false
	for i, w := range words {
		folded, _ := foldLookalikes(w)
		core := strings.Trim(folded, "()[]{}<>\"'.,:;!*")
		if core == "CONFIRMED" || core == "CRITICAL" {
			words[i] = strings.Replace(folded, core, "UNVERIFIED", 1)
			changed = true
			continue
		}
		if key, value, ok := strings.Cut(w, "="); ok {
			switch claimKeyFold(key) {
			case "isfinding", "finding", "confirmed",
				"isconfirmed", "reportable", "severity",
				"authenticated", "verified":
				lower := strings.ToLower(value)
				for _, v := range []string{"true", "yes", "critical", "high"} {
					if strings.HasPrefix(lower, v) {
						words[i] = key + "=false" + value[len(v):]
						changed = true
					}
				}
			}
		}
		// Colon-attached form ("severity:critical") is
		// the same assignment (review 2026-12-29).
		if key, value, ok := strings.Cut(w, ":"); ok {
			switch claimKeyFold(key) {
			case "isfinding", "finding", "confirmed",
				"isconfirmed", "reportable", "severity",
				"authenticated", "verified":
				lower := strings.ToLower(value)
				for _, v := range []string{"true", "yes", "critical", "high"} {
					if strings.HasPrefix(lower, v) {
						words[i] = key + ":false" + value[len(v):]
						changed = true
					}
				}
			}
		}
	}
	claimKey := func(word string) bool {
		switch claimKeyFold(word) {
		case "isfinding", "finding", "confirmed",
			"isconfirmed", "reportable", "severity",
			"authenticated", "verified":
			return true
		}
		return false
	}
	forceFalse := func(i int) {
		lower := strings.ToLower(words[i])
		for _, v := range []string{"true", "yes", "critical", "high"} {
			if strings.HasPrefix(lower, v) {
				words[i] = "false" + words[i][len(v):]
				changed = true
			}
		}
	}
	for i := 0; i+1 < len(words); i++ {
		key := claimKeyFold(strings.TrimSuffix(words[i], ":"))
		if key == "severity" || key == "isfinding" ||
			key == "finding" || key == "confirmed" {
			forceFalse(i + 1)
		}
		// Spaced equals forms ("isFinding = true",
		// "isFinding= true", "isFinding =true") are the
		// same assignment with padding (review
		// 2026-12-29).
		if claimKey(words[i]) {
			if words[i+1] == "=" && i+2 < len(words) {
				forceFalse(i + 2)
			} else if strings.HasPrefix(words[i+1], "=") {
				lower := strings.ToLower(words[i+1][1:])
				for _, v := range []string{"true", "yes", "critical", "high"} {
					if strings.HasPrefix(lower, v) {
						words[i+1] = "=false" + words[i+1][1+len(v):]
						changed = true
					}
				}
			}
		}
		if strings.HasSuffix(words[i], "=") &&
			claimKey(strings.TrimSuffix(words[i], "=")) {
			forceFalse(i + 1)
		}
	}
	if !changed {
		return s
	}
	return strings.Join(words, " ")
}

// neutraliseClaimRuleID replaces claim segments in a
// rule ID (CONFIRMED_BOLA_FINDING -> UNVERIFIED_BOLA_
// UNVERIFIED); known/signal rule IDs carry none.
func neutraliseClaimRuleID(id string) string {
	parts := strings.FieldsFunc(id, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	})
	changed := false
	for i, part := range parts {
		switch strings.ToUpper(part) {
		case "CONFIRMED", "FINDING", "FINDINGS", "CRITICAL",
			"AUTHENTICATED", "VERIFIED", "CONFIRMEDFINDING":
			parts[i] = "UNVERIFIED"
			changed = true
		}
	}
	if !changed {
		return id
	}
	return strings.Join(parts, "_")
}

// neutraliseClaimLabel is neutraliseClaimRuleID for a
// free label (signal module/verdict), preserving the
// label's separator style where possible.
func neutraliseClaimLabel(s string) string {
	folded, _ := foldLookalikes(s)
	parts := strings.FieldsFunc(folded, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == ' '
	})
	changed := false
	for i, part := range parts {
		switch strings.ToLower(part) {
		case "confirmed", "finding", "findings", "critical",
			"authenticated", "verified", "confirmedfinding":
			parts[i] = "unverified"
			changed = true
		}
	}
	if !changed {
		return s
	}
	sep := "_"
	if !strings.Contains(folded, "_") && strings.Contains(folded, "-") {
		sep = "-"
	} else if !strings.ContainsAny(folded, "_-") &&
		strings.Contains(folded, " ") {
		sep = " "
	}
	return strings.Join(parts, sep)
}
