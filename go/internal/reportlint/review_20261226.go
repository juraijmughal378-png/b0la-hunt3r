package reportlint

import (
	"regexp"
	"strconv"
	"strings"
)

// Review 2026-12-26 (Week 4 Oracle): gate parity with
// what the client report refuses to print.
//
// A CONFIRMED cache_leak / field_stripped_read finding
// passed clean (the oracle downgrades both classes; the
// matrix and client report demote them, however spelled),
// an invisible-only id or analyst downgrade note counted
// as present, a fullwidth duplicate id was a second
// finding, disguised absent-evidence references
// ("Ｎ／Ａ", "n<ZWSP>a", "evidence pending") counted as
// replayable evidence, a fix naming the owner but no
// action — or negating the fix — shipped clean, a raw
// canary marker was no secret shape at all, prose counts
// in the executive summary/body were never compared with
// the finding list, and a hand-built Result with a
// disguised "error" severity passed. Cleanup-unverified
// and integrity/authenticity labelling had no field to
// gate on at all; both are now explicit optional inputs
// (nil = not supplied to the gate, the SummaryClaim
// convention) so a caller that records them gets them
// checked on the finding.

// proseConfirmedRe / proseNoConfirmedRe are the narrow
// prose count claims the gate compares with the list:
// "5 confirmed findings", "no confirmed findings".
// Wider prose ("confirmed broken object level
// authorization issues") is not a count claim.
var (
	proseConfirmedRe   = regexp.MustCompile(`(?i)\b(\d+)\s+confirmed\s+findings?\b`)
	proseNoConfirmedRe = regexp.MustCompile(`(?i)\b(?:no|zero)\s+confirmed\s+findings?\b`)
)

// lintProseCounts compares confirmed-count claims in the
// executive summary and body with the confirmed findings
// actually listed. A candidate/inconclusive check named
// in prose as a confirmed finding is the inflation the
// summary-claim check already refuses in numbers.
func lintProseCounts(doc Document, confirmed int, add addFunc) {
	seen := map[int]bool{}
	for _, text := range []string{doc.ExecutiveSummary, doc.Body} {
		normalised := normalizeForScan(text)
		for _, m := range proseConfirmedRe.FindAllStringSubmatch(normalised, -1) {
			n, err := strconv.Atoi(m[1])
			if err != nil || seen[n] {
				continue
			}
			seen[n] = true
			if n != confirmed {
				add(SeverityError, CodeCountsMismatch, "",
					"report prose claims %d confirmed finding(s) but %d are listed as CONFIRMED",
					n, confirmed)
			}
		}
		if confirmed > 0 && proseNoConfirmedRe.MatchString(normalised) && !seen[0] {
			seen[0] = true
			add(SeverityError, CodeCountsMismatch, "",
				"report prose claims no confirmed findings but %d are listed as CONFIRMED",
				confirmed)
		}
	}
}

// absentEvidenceRef reports whether a reference is the
// absence of evidence wearing a string, however spelled:
// fullwidth, format-split, punctuated or reworded.
func absentEvidenceRef(ref string) bool {
	folded := strings.ToLower(normalizeForScan(ref))
	folded = strings.NewReplacer("_", " ", "-", " ").Replace(folded)
	folded = strings.Join(strings.Fields(folded), " ")
	folded = strings.Trim(folded, " .;:!,")
	switch folded {
	case "", "-", "n/a", "na", "none", "null", "pending",
		"not available", "missing", "absent", "unavailable",
		"evidence pending", "no evidence", "tbd", "todo":
		return true
	}
	return false
}

// integrityOverclaim reports whether an integrity label
// claims a verified signature or verified authenticity,
// however spelled. This gate (like clientreport) holds
// no key: a present signature is present-but-not-
// verified, and authenticity is never verified. The
// honest negated forms ("NOT verified", "not verified
// by this report") are not overclaims.
func integrityOverclaim(label string) bool {
	folded := strings.ToLower(normalizeForScan(label))
	folded = strings.Join(strings.Fields(folded), " ")
	for _, phrase := range []string{
		"signature verified", "verified signature",
		"authenticity verified", "verified authenticity",
		"authenticity is verified", "signature is verified",
		"signed and verified",
	} {
		for rest := folded; ; {
			i := strings.Index(rest, phrase)
			if i < 0 {
				break
			}
			before := rest[:i]
			if !strings.HasSuffix(before, "not ") &&
				!strings.HasSuffix(before, "never ") {
				return true
			}
			rest = rest[i+len(phrase):]
		}
	}
	return false
}
