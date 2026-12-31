package clientreport

import (
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Review 2026-12-26 (Week 4 Oracle): the confirmation bar
// the executive summary asserts, enforced at render time.
//
// Lane H (2026-12-25) demoted hand-built findings whose
// verdict was not confirmed or whose rule read as
// non-confirming. The summary also claims every finding
// was proven under a second identity and reproduced on a
// second clean run — but a hand-built finding with one
// run, no second clean run, the same identity on both
// sides (however spelled), a downgrade class
// (cache_leak / field_stripped_read, supplied or derived
// from the pack title), or a pack whose manifest failed
// verification (or whose copies disagreed about it)
// still rendered and counted under that claim. Build's
// contract check catches the run/identity cases for
// packs it aggregates; renderable() is the gate for
// every other route in, so the bar lives here and the
// taxonomy model shares it.

// canonicalFindingClass is the class a finding renders
// with: a supplied class that folds to a known class
// (disguised spellings included) is that class; an
// empty or unknown supplied class falls back to the
// class the pack itself proves (deriveClass), never a
// generic label over a pack that proves a delete.
func canonicalFindingClass(f Finding) string {
	if folded := foldIdent(f.Class); knownClasses[folded] {
		return folded
	}
	return deriveClass(f.Pack)
}

// findingRenderable reports whether a Finding may render
// and count as a confirmed finding: confirmed verdict,
// no non-confirming rule, second clean run recorded,
// two distinct named identities, no downgrade class,
// and no failed/conflicting manifest labelling (an
// untrusted pack cannot confirm anything).
func findingRenderable(f Finding) bool {
	return strings.TrimSpace(scrub(f.Pack.Oracle.Verdict)) ==
		proofcontract.VerdictConfirmed && demotionReason(f) == ""
}

// demotionReason is why a claimed finding does not meet
// the confirmation bar, as a triage sentence; "" when it
// does. A non-confirmed verdict needs no reason beyond
// itself and also returns "" here — callers state it
// only beside a confirmed claim.
func demotionReason(f Finding) string {
	p := f.Pack
	if strings.TrimSpace(scrub(p.Oracle.Verdict)) != proofcontract.VerdictConfirmed {
		return ""
	}
	switch {
	case disguisedNonConfirmingRule(p.Oracle.Rule):
		return " Its oracle rule does not confirm a finding, so the confirmed verdict is not accepted."
	case p.Reproduction.Runs < 2 || !p.Reproduction.SecondRunConfirmed:
		return " It was not reproduced on a second clean run, so it is a candidate, not a confirmed finding."
	case foldIdent(p.Identities.Owner) == "" ||
		foldIdent(p.Identities.AccessedAs) == "" ||
		foldIdent(p.Identities.Owner) == foldIdent(p.Identities.AccessedAs):
		return " It does not record two distinct identities, so no cross-identity proof is shown."
	case disguisedNonReportableClass(f.Class) ||
		canonicalFindingClass(f) == "cache_leak" ||
		deriveClass(p) == "cache_leak":
		return " Its class is a downgrade class the oracle never reports as a finding."
	case f.Integrity.Manifest == ManifestInvalid ||
		f.Integrity.Manifest == ManifestConflicting:
		return " Its pack manifest failed verification or duplicate copies disagreed about it, so the pack contents are untrusted and cannot confirm a finding."
	}
	return ""
}

// cleanupLine is the per-finding cleanup statement. A
// write/delete finding whose cleanup was not verified
// (or not recorded) must say so on the finding itself —
// before this review only matrix rows carried the
// warning, so a client could hand the target back with
// the test object unrestored and never be told. A plain
// read finding with no write record gets no line.
func cleanupLine(f Finding) string {
	if f.Pack.Write != nil {
		if f.Pack.Write.CleanupVerified {
			return "Cleanup verified: yes (test object restored/re-planted and checked)."
		}
		return "⚠ Cleanup verified: no — the test object may not have been restored; " +
			"verify or restore it manually before retesting or handing the target back."
	}
	switch classOf(f) {
	case "object_write", "object_delete", "state_transition":
		return "⚠ Cleanup status not recorded for this state-changing finding — " +
			"verify the test object was restored before retesting or handing the target back."
	}
	return ""
}

// remediationState classifies the pack's own remediation:
// missing (empty/invisible-only), generic (present but
// naming no authorisation check to change), or specific.
// The renderers must not claim a finding-specific pack
// remediation governs when there is none, and must flag
// a generic one so the class pattern is what the client
// follows.
func remediationState(p proofcontract.Pack) string {
	text := strings.TrimSpace(scrub(p.Remediation))
	if text == "" {
		return "missing"
	}
	lower := strings.ToLower(text)
	for _, term := range []string{
		"owner", "tenant", "role", "permission", "authoriz",
		"authoris", "access control", "scope", "deny",
		"404", "403", "cache-control", "no-store", "privileg",
	} {
		if strings.Contains(lower, term) {
			return "specific"
		}
	}
	return "generic"
}

// foldScrubDisguise folds fullwidth ASCII and Unicode
// spaces to their ASCII forms. It is a detection view
// for scrub: a secret label spelled "ｐａｓｓｗｏｒｄ："
// or separated by a non-breaking space reads as the
// label to a human but matched no redaction pattern.
// Lane J 2026-12-31: circled, mathematical, homoglyph
// and accented label spellings ("ⓟⓐⓢⓢ…", "pàssword=",
// "pаssword=") and combining-mark splits fold too, case
// preserved; scrub only adopts the folded view when it
// actually redacts, so ordinary non-Latin prose in a
// field with no secret is never mangled.
func foldScrubDisguise(s string) string {
	return separatedPassFold(leetFoldTokens(strings.Map(func(r rune) rune {
		switch {
		case r >= '！' && r <= '～':
			return r - '！' + '!'
		case r >= 0x24b6 && r <= 0x24cf: // circled capitals
			return 'A' + (r - 0x24b6)
		case r >= 0x24d0 && r <= 0x24e9: // circled small
			return 'a' + (r - 0x24d0)
		case r >= 0x1d400 && r <= 0x1d6a5: // mathematical
			return foldMathRune(r)
		case r >= 0x0300 && r <= 0x036f:
			return -1 // combining mark spliced into a label
		case r == '　' || r == '\u00a0' ||
			(r >= '\u2000' && r <= '\u200a') ||
			r == '\u202f' || r == '\u205f':
			return ' '
		}
		if folded, ok := identHomoglyphs[r]; ok {
			return folded
		}
		return r
	}, s)))
}

// leetFoldTokens folds leetspeak spellings of sensitive
// labels (lane J 2026-12-31: "passw0rd=", "p@ssword=",
// "$ecret=", "t0ken=" read as the label but matched no
// pattern; SARIF already folded these). Only a token
// whose folded form carries a sensitive stem folds, so
// ordinary digit-bearing text is untouched — and
// unallocated: the scan is byte-wise and the input is
// returned as-is when no token qualifies.
func leetFoldTokens(s string) string {
	isToken := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '@' || c == '$' ||
			c == '_' || c == '-'
	}
	leetByte := func(c byte) (byte, bool) {
		switch c {
		case '0':
			return 'o', true
		case '1':
			return 'i', true
		case '3':
			return 'e', true
		case '4':
			return 'a', true
		case '5':
			return 's', true
		case '7':
			return 't', true
		case '@':
			return 'a', true
		case '$':
			return 's', true
		}
		return c, false
	}
	var out []byte
	for i := 0; i < len(s); {
		if !isToken(s[i]) {
			i++
			continue
		}
		j := i
		hasLeet, hasLetter := false, false
		for j < len(s) && isToken(s[j]) {
			if _, ok := leetByte(s[j]); ok {
				hasLeet = true
			}
			if (s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z') {
				hasLetter = true
			}
			j++
		}
		if hasLeet && hasLetter {
			folded := make([]byte, j-i)
			for k := i; k < j; k++ {
				folded[k-i], _ = leetByte(s[k])
			}
			stemCheck := strings.ToLower(strings.NewReplacer(
				"_", "", "-", "").Replace(string(folded)))
			for _, stem := range leetSensitiveStems {
				if strings.Contains(stemCheck, stem) {
					if out == nil {
						out = []byte(s)
					}
					copy(out[i:j], folded)
					break
				}
			}
		}
		i = j
	}
	if out == nil {
		return s
	}
	return string(out)
}

var leetSensitiveStems = []string{"password", "passwd", "passphrase",
	"secret", "token", "apikey", "session", "authorization", "cookie",
	"credential", "bearer", "privatekey", "clientsecret",
	"accesstoken", "authtoken"}

// separatedPassFold glues "pass-word" / "pass word" /
// "pass_phrase" label spellings (lane J 2026-12-31) in
// the detection view; scrub adopts the folded view only
// when it actually redacts. ASCII-only matching:
// strings.ToLower can change byte length (İ), which
// would misalign every index after it.
func separatedPassFold(s string) string {
	hasPrefixFold := func(at int, word string) bool {
		if at+len(word) > len(s) {
			return false
		}
		for k := 0; k < len(word); k++ {
			c := s[at+k]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != word[k] {
				return false
			}
		}
		return true
	}
	matchAt := func(i int) bool {
		return hasPrefixFold(i, "pass") && i+4 < len(s) &&
			(s[i+4] == '-' || s[i+4] == '_' || s[i+4] == ' ') &&
			(hasPrefixFold(i+5, "word") || hasPrefixFold(i+5, "phrase"))
	}
	// Allocation-free when nothing qualifies (the scrub
	// gates pin zero allocs on clean prose).
	first := -1
	for i := 0; i < len(s); i++ {
		if matchAt(i) {
			first = i
			break
		}
	}
	if first < 0 {
		return s
	}
	var b strings.Builder
	b.WriteString(s[:first])
	for i := first; i < len(s); {
		if matchAt(i) {
			b.WriteString(s[i : i+4])
			i += 5
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
