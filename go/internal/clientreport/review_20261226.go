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
func foldScrubDisguise(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '！' && r <= '～':
			return r - '！' + '!'
		case r == '　' || r == '\u00a0' ||
			(r >= '\u2000' && r <= '\u200a') ||
			r == '\u202f' || r == '\u205f':
			return ' '
		}
		return r
	}, s)
}
