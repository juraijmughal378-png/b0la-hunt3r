package dvgaprobe

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// Classification labels what a judged path actually
// proved, separating the two exposures that must never
// be conflated in a report (docs/graphql-confirmation-
// prep.md §3): another account reaching the owner's
// private paste is cross-account BOLA; NO account being
// needed is unauthenticated disclosure, the broader
// exposure. Labelling the second as BOLA understates
// it and points remediation at ownership scoping when
// the real fix starts at authentication.
type Classification string

const (
	// ClassificationCrossAccountBOLA: cross-account leg
	// CONFIRMED and anonymous leg cleanly refused.
	ClassificationCrossAccountBOLA Classification = "cross_account_bola"
	// ClassificationUnauthenticatedDisclosure: anonymous
	// leg CONFIRMED, whatever the cross-account leg did.
	ClassificationUnauthenticatedDisclosure Classification = "unauthenticated_disclosure"
	// ClassificationDefended: both legs cleanly refused.
	ClassificationDefended Classification = "defended"
	// ClassificationCandidate: something confirmed or
	// refused beside an unjudgeable leg; not reportable.
	ClassificationCandidate Classification = "candidate_inconclusive"
)

// Unauthenticated finding classes, one per path kind so
// grouping by Class never merges them with the
// object_read/write/delete BOLA classes.
const (
	ClassUnauthenticatedRead   oracle.Class = "unauthenticated_read"
	ClassUnauthenticatedWrite  oracle.Class = "unauthenticated_write"
	ClassUnauthenticatedDelete oracle.Class = "unauthenticated_delete"
)

// AnonymousLabel is the reserved label of the
// unauthenticated leg (no auth headers sent). Operator
// identities may not use it: a provisioned account
// called "anonymous" would make every reason string
// and evidence row ambiguous.
const AnonymousLabel = "anonymous"

func anonymousIdentity() Identity {
	return Identity{Label: AnonymousLabel}
}

// unauthClass maps a judged path's base class to its
// unauthenticated counterpart. The mapping is exact:
// an unknown base (empty, another finding family, an
// already-unauthenticated class, a misspelling) maps
// to no class, never defaulting to read — a write or
// delete path mislabelled unauthenticated_read would
// understate the exposure and misdirect the fix.
func unauthClass(base oracle.Class) oracle.Class {
	switch base {
	case oracle.ClassObjectRead:
		return ClassUnauthenticatedRead
	case oracle.ClassObjectWrite:
		return ClassUnauthenticatedWrite
	case oracle.ClassObjectDelete:
		return ClassUnauthenticatedDelete
	default:
		return ""
	}
}

// validBaseClass reports whether base is one of the
// three path kinds this probe judges. classifyLegs
// fails closed on anything else.
func validBaseClass(base oracle.Class) bool {
	return unauthClass(base) != ""
}

// classifyLegs folds the cross-account and anonymous
// leg verdicts into the path verdict. Rules:
//   - anonymous CONFIRMED is reportable unauthenticated
//     disclosure on its own; the cross-account leg
//     neither adds to nor dirties that proof.
//   - cross-account CONFIRMED is reportable BOLA only
//     beside a cleanly refused anonymous leg. An
//     unjudgeable anonymous leg is a dirty control and
//     downgrades to candidate, mirroring the prep
//     checklist: without it, "cross-account" is a guess
//     about who else can reach the object.
//   - both refused is defended; anything beside an
//     inconclusive leg without an anonymous
//     confirmation is inconclusive, never rounded.
//   - an unknown base class is inconclusive for every
//     leg shape, and out-of-vocabulary leg verdicts
//     never confirm or defend (an anonymous CONFIRMED
//     still stands alone beside a garbage cross leg:
//     that proof needs no cross-account comparison).
func classifyLegs(cross, anon oracle.Verdict, base oracle.Class) (oracle.Verdict, oracle.Class, Classification, bool) {
	if !validBaseClass(base) {
		return oracle.Inconclusive, "", ClassificationCandidate, false
	}
	switch {
	case anon == oracle.Confirmed:
		return oracle.Confirmed, unauthClass(base),
			ClassificationUnauthenticatedDisclosure, true
	case cross == oracle.Confirmed && anon == oracle.NotConfirmed:
		return oracle.Confirmed, base,
			ClassificationCrossAccountBOLA, true
	case cross == oracle.NotConfirmed && anon == oracle.NotConfirmed:
		return oracle.NotConfirmed, "", ClassificationDefended, false
	default:
		return oracle.Inconclusive, "", ClassificationCandidate, false
	}
}

// cleanLegReason renders one leg reason for the
// report surface: control characters (which an
// operator label interpolated into a leg reason could
// carry) are flattened to spaces so a reason cannot
// forge extra report lines, and an empty reason is
// named explicitly instead of leaving a blank a
// skimmed report could misread as a clean leg.
// Unicode line/paragraph separators and format
// characters (bidi overrides/isolates/marks,
// zero-width space, BOM, annotation anchors —
// unicode.Cf) forge or reorder report lines exactly
// like \n does in renderers that honour them, so
// they flatten too (lane C: U+2028 in an operator
// label passed validIdentityLabel and this cleaner
// untouched; review 2026-12-23: the cleaner named
// only some Cf ranges, so U+061C/U+206A/U+FFF9 rode
// through).
func cleanLegReason(reason string) string {
	cleaned := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			return ' '
		case r == '\u2028' || r == '\u2029':
			return ' '
		}
		return r
	}, reason)
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return "no reason recorded"
	}
	return cleaned
}

// combineLegs builds one Result from its two legs,
// keeping both leg verdicts and reasons on the record
// so a report can show exactly which exposure proved.
func combineLegs(path string, base oracle.Class,
	crossVerdict oracle.Verdict, crossReason string,
	anonVerdict oracle.Verdict, anonReason string) Result {
	verdict, class, classification, reportable :=
		classifyLegs(crossVerdict, anonVerdict, base)
	reason := fmt.Sprintf("cross-account leg: %s; anonymous leg: %s",
		cleanLegReason(crossReason), cleanLegReason(anonReason))
	switch classification {
	case ClassificationUnauthenticatedDisclosure:
		reason += " — unauthenticated disclosure (no account needed), not cross-account BOLA"
		if crossVerdict == oracle.Confirmed {
			reason += "; cross-account access also confirmed but is subsumed by the anonymous exposure"
		}
	case ClassificationCrossAccountBOLA:
		reason += " — cross-account BOLA (anonymous leg refused)"
	case ClassificationDefended:
		reason += " — defended (both legs refused)"
	case ClassificationCandidate:
		switch {
		case !validBaseClass(base):
			reason += " — candidate only: unknown path class, label withheld"
		case crossVerdict == oracle.Confirmed && anonVerdict == oracle.Inconclusive:
			reason += " — candidate only: anonymous control unjudgeable, BOLA label withheld"
		default:
			reason += " — candidate only: at least one leg unjudgeable, label withheld"
		}
	}
	return Result{
		Path:                path,
		Verdict:             verdict,
		Class:               class,
		Classification:      classification,
		CrossAccountVerdict: crossVerdict,
		AnonymousVerdict:    anonVerdict,
		Reason:              reason,
		Reportable:          reportable,
	}
}

// actorName renders an identity for reason strings;
// the anonymous leg is named as unauthenticated so a
// skimmed report cannot read it as a third account.
// The reserved-label comparison goes through
// labelKey, like every other label judgement: a
// format-character spelling ("anonymous\u200c")
// with no headers is the anonymous leg, not a named
// account that happens to render as one.
func actorName(id Identity) string {
	label := strings.TrimSpace(id.Label)
	if strings.EqualFold(labelKey(label), AnonymousLabel) &&
		len(id.Headers) == 0 {
		return "anonymous (unauthenticated)"
	}
	if label == "" {
		return "unnamed identity"
	}
	return label
}
