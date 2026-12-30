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
	proseConfirmedRe = regexp.MustCompile(
		`(?i)\b(\d+|one|two|three|four|five|six|seven|eight|nine|ten|` +
			`eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|` +
			`eighteen|nineteen|twenty)\s+confirmed\s+findings?\b`)
	// Lane R 2026-12-30: the colon form is the same claim.
	proseConfirmedColonRe = regexp.MustCompile(
		`(?i)\bconfirmed\s+findings?\s*[:=]\s*(\d+|one|two|three|four|five|six|seven|eight|nine|ten|` +
			`eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|` +
			`eighteen|nineteen|twenty)\b`)
	proseNoConfirmedRe = regexp.MustCompile(`(?i)\b(?:no|zero)\s+confirmed\s+findings?\b`)
)

var proseCountWords = map[string]int{
	"one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
	"six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
	"eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
	"fifteen": 15, "sixteen": 16, "seventeen": 17,
	"eighteen": 18, "nineteen": 19, "twenty": 20,
}

// lintProseCounts compares confirmed-count claims in the
// report's prose with the confirmed findings actually
// listed. A candidate/inconclusive check named in prose
// as a confirmed finding is the inflation the
// summary-claim check already refuses in numbers. Lane R
// 2026-12-30: the title and finding title/description
// are prose the gate already scans, so a count claim
// there recounts too, and a digit string too large for
// int is a mismatch, not a claim to skip on the Atoi
// error.
func lintProseCounts(doc Document, confirmed int, add addFunc) {
	seen := map[int]bool{}
	claim := func(raw string) {
		n, ok := proseCountWords[strings.ToLower(raw)]
		if !ok {
			var err error
			if n, err = strconv.Atoi(raw); err != nil {
				// Digits only (the regex guarantees
				// it), so the error is range: the
				// claim exceeds any listable count.
				if !seen[-1] {
					seen[-1] = true
					add(SeverityError, CodeCountsMismatch, "",
						"report prose claims an implausibly large number of confirmed findings but %d are listed as CONFIRMED",
						confirmed)
				}
				return
			}
		}
		if seen[n] {
			return
		}
		seen[n] = true
		if n != confirmed {
			add(SeverityError, CodeCountsMismatch, "",
				"report prose claims %d confirmed finding(s) but %d are listed as CONFIRMED",
				n, confirmed)
		}
	}
	texts := []string{doc.Title, doc.ExecutiveSummary, doc.Body}
	for _, f := range doc.Findings {
		texts = append(texts, f.Title, f.Description)
	}
	for _, text := range texts {
		normalised := normalizeForScan(text)
		for _, m := range proseConfirmedRe.FindAllStringSubmatch(normalised, -1) {
			claim(m[1])
		}
		for _, m := range proseConfirmedColonRe.FindAllStringSubmatch(normalised, -1) {
			claim(m[1])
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
//
// Lane R 2026-12-30: judged on tokens, not substrings.
// The phrase list missed "verified-signature",
// "signature: verified" and "signed & verified", and
// substring matching flagged the honest "unverified
// signature". A "verified" (or "verification ... passed")
// token near a signature/authenticity/signed token is
// the claim, unless a negator sits in or just before
// the span.
func integrityOverclaim(label string) bool {
	tokens := strings.FieldsFunc(
		strings.ToLower(normalizeForScan(label)),
		func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < '0' || r > '9')
		})
	negated := func(lo, hi int) bool {
		for i := lo - 1; i <= hi; i++ {
			if i < 0 || i >= len(tokens) {
				continue
			}
			switch tokens[i] {
			case "not", "never", "no", "non":
				return true
			}
		}
		return false
	}
	near := func(i int, dist int, words ...string) []int {
		var hits []int
		for j := i - dist; j <= i+dist; j++ {
			if j < 0 || j >= len(tokens) || j == i {
				continue
			}
			for _, w := range words {
				if tokens[j] == w {
					hits = append(hits, j)
				}
			}
		}
		return hits
	}
	span := func(a, b int) (int, int) {
		if a > b {
			return b, a
		}
		return a, b
	}
	for i, tok := range tokens {
		switch tok {
		case "verified":
			// Asymmetric: the subject may precede by
			// up to three tokens ("signature is now
			// verified") but only immediately follow
			// ("verified signature"), so "verified
			// checksum; signature present" stays clean.
			for _, j := range near(i, 3,
				"signature", "authenticity", "signed") {
				if j > i+1 {
					continue
				}
				lo, hi := span(i, j)
				if !negated(lo, hi) {
					return true
				}
			}
		case "verification":
			for _, j := range near(i, 2, "signature", "authenticity") {
				for _, k := range near(i, 3,
					"passed", "succeeded", "successful", "ok") {
					lo, _ := span(i, j)
					_, hi := span(i, k)
					if lo > k {
						lo = k
					}
					if hi < j {
						hi = j
					}
					if !negated(lo, hi) {
						return true
					}
				}
			}
		}
	}
	return false
}
