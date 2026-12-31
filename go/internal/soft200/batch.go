package soft200

import (
	"crypto/sha256"
	"encoding/hex"
)

// Batch first-element judge (2026-12-22 research): some
// batch endpoints authorise only the first ID in the array
// — if the first object is the caller's, the whole batch
// returns, foreign objects included; if the first is
// foreign, the batch is refused/filtered. A single mixed
// batch cannot distinguish that from per-element checks or
// no checks at all: the pattern is visible only by mixing
// own and foreign IDs in different orders and comparing
// which foreign elements come back in which position.
//
// JudgeBatch is that comparison, deterministic and offline.
// It consumes per-element outcomes from recorded batch
// READ probes (the caller sends the probes; this package
// sends nothing; write/delete batch authorisation must be
// verified by observed state change, not by element
// outcomes — see the package doc) and classifies:
//
//   - FirstElementOnly: a foreign element returned when it
//     was not first, and was blocked when it was first.
//     The ownership check runs on element zero only.
//   - PerElementEnforcement: a foreign element was blocked
//     even behind the caller's own first element, in a
//     probe where the caller's own element did return
//     (so the batch itself worked).
//   - NoEnforcement: the same foreign element returned in
//     both positions. Two different foreign elements, one
//     returned in each position, do not prove it: both
//     could be legitimately shared objects (the same
//     same-ID discipline first-element-only already had;
//     adversarial review 2026-12-23). ForeignLeaked still
//     reports the returns.
//   - Inconclusive: anything else — one order never probed,
//     no own-element baseline, contradictory probes, unknown
//     outcomes in the decisive position, mislabelled IDs.
//     ForeignLeaked still reports whether any foreign
//     element demonstrably returned, so a proven leak with
//     an unproven pattern is never silently dropped.

// Pattern is the batch authorisation pattern classification.
type Pattern string

const (
	PatternFirstElementOnly Pattern = "first_element_only"
	PatternPerElement       Pattern = "per_element_enforcement"
	PatternNoEnforcement    Pattern = "no_enforcement"
	PatternInconclusive     Pattern = "inconclusive"
)

// Batch rules.
const (
	RuleBatchFirstOnly     = "foreign_returned_only_when_not_first"
	RuleBatchPerElement    = "foreign_blocked_behind_own_first"
	RuleBatchNoEnforcement = "foreign_returned_in_both_positions"
	RuleBatchInsufficient  = "insufficient_batch_evidence"
	RuleBatchContradictory = "contradictory_batch_probes"
	RuleBatchNoBaseline    = "no_own_element_baseline"
	RuleBatchMislabelled   = "mislabelled_element_ids"
)

// Outcome is one element's observed result in a batch
// response.
type Outcome string

const (
	// OutcomeReturned: the element's data was in the response.
	OutcomeReturned Outcome = "returned"
	// OutcomeOmitted: the element was filtered out of an
	// otherwise successful batch response.
	OutcomeOmitted Outcome = "omitted"
	// OutcomeError: the element (or whole batch) errored /
	// was refused for this element.
	OutcomeError Outcome = "error"
	// OutcomeUnknown: the element's fate could not be read
	// from the response. Unknown is never evidence.
	OutcomeUnknown Outcome = "unknown"
)

// BatchElement is one requested ID and its observed fate.
// Foreign marks an ID owned by another identity; own IDs
// have Foreign=false. Elements are listed in request order.
type BatchElement struct {
	ID      string
	Foreign bool
	Outcome Outcome
}

// BatchProbe is one recorded batch request. Status is the
// batch response status (0 if unrecorded; element outcomes
// are then trusted as given). A 5xx probe is ignored: its
// outcomes say nothing about authorisation.
type BatchProbe struct {
	Label    string
	Status   int
	Elements []BatchElement
}

// BatchResult is the pattern plus the evidence behind it.
// ForeignLeaked is true when any foreign element was
// observed returned, whatever the pattern verdict.
type BatchResult struct {
	Pattern       Pattern
	Rule          string
	Reason        string
	ForeignLeaked bool
	// Evidence counts, for the report.
	ProbesUsed           int
	ProbesIgnored        int
	ForeignFirstReturned int
	ForeignFirstBlocked  int
	ForeignLaterReturned int
	ForeignLaterBlocked  int
	OwnReturned          int
}

// JudgeBatch classifies the authorisation pattern from
// mixed-order batch probes. See the package-level pattern
// definitions above; insufficient or contradictory
// evidence is inconclusive with the missing probe named.
func JudgeBatch(probes []BatchProbe) BatchResult {
	var r BatchResult

	// ID labelling must be consistent: the same ID cannot
	// be own in one probe and foreign in another.
	foreignByID := map[string]bool{}
	for _, p := range probes {
		for _, el := range p.Elements {
			if el.ID == "" {
				continue
			}
			if prev, seen := foreignByID[el.ID]; seen && prev != el.Foreign {
				r.Pattern = PatternInconclusive
				r.Rule = RuleBatchMislabelled
				// Lane E 2026-12-23: never quote the ID — an
				// element ID can be a signed token, and the
				// reason lands in reports/logs. A short
				// deterministic hash label identifies it
				// across runs without publishing it.
				sum := sha256.Sum256([]byte(el.ID))
				r.Reason = "an element ID (label element-" +
					hex.EncodeToString(sum[:6]) +
					", value withheld) is labelled both own and foreign across probes"
				r.ForeignLeaked = anyForeignReturned(probes)
				return r
			}
			foreignByID[el.ID] = el.Foreign
		}
	}

	// laterBlockedWithOwn is the per-element proof: foreign
	// blocked behind an own element that did return, so the
	// batch worked and the foreign element specifically was
	// refused. A foreign element "blocked" only inside a
	// wholly-refused batch proves nothing per-element.
	laterBlockedWithOwn := false
	// First-element-only is a claim about ONE foreign object
	// in two positions (wave 3B): f1 blocked first plus f2
	// returned later fits per-element enforcement (f1
	// private, f2 shared), so the decisive pair must share a
	// non-empty ID. Counts stay aggregate for the report;
	// only the pattern attribution is same-ID-gated.
	firstBlockedIDs := map[string]bool{}
	firstReturnedIDs := map[string]bool{}
	laterReturnedIDs := map[string]bool{}
	laterBlockedWithOwnIDs := map[string]bool{}

	for _, p := range probes {
		if p.Status >= 500 || len(p.Elements) == 0 ||
			refusalStatusWithReturns(p) {
			r.ProbesIgnored++
			continue
		}
		r.ProbesUsed++
		// A later-position foreign outcome is decisive only
		// in the position the pattern claims (review
		// 2026-12-22): [foreign blocked, foreign returned,
		// own returned] was classified first-element-only,
		// but the foreign element returned behind a blocked
		// foreign element, not behind an own first element
		// — a first-element check would have refused the
		// whole batch, so that probe fits no known pattern.
		// A later return behind an own first element, or
		// behind a returned foreign first element (an
		// all-foreign batch returning proves no check at
		// all), still counts; a later block counts only
		// behind an own first element.
		firstIsOwn := len(p.Elements) > 0 && !p.Elements[0].Foreign
		firstForeignReturned := len(p.Elements) > 0 &&
			p.Elements[0].Foreign && p.Elements[0].Outcome == OutcomeReturned
		ownReturnedHere := false
		for _, el := range p.Elements {
			if !el.Foreign && el.Outcome == OutcomeReturned {
				ownReturnedHere = true
				r.OwnReturned++
			}
		}
		for i, el := range p.Elements {
			if !el.Foreign {
				continue
			}
			switch el.Outcome {
			case OutcomeReturned:
				r.ForeignLeaked = true
				if i == 0 {
					r.ForeignFirstReturned++
					if el.ID != "" {
						firstReturnedIDs[el.ID] = true
					}
				} else if firstIsOwn || firstForeignReturned {
					r.ForeignLaterReturned++
					if el.ID != "" {
						laterReturnedIDs[el.ID] = true
					}
				}
			case OutcomeOmitted, OutcomeError:
				if i == 0 {
					r.ForeignFirstBlocked++
					if el.ID != "" {
						firstBlockedIDs[el.ID] = true
					}
				} else if firstIsOwn {
					r.ForeignLaterBlocked++
					if ownReturnedHere {
						laterBlockedWithOwn = true
						if el.ID != "" {
							laterBlockedWithOwnIDs[el.ID] = true
						}
					}
				}
			default: // unknown / unrecognised: not evidence
			}
		}
	}

	inconclusive := func(rule, reason string) BatchResult {
		r.Pattern = PatternInconclusive
		r.Rule = rule
		r.Reason = reason
		return r
	}

	if r.ProbesUsed == 0 {
		return inconclusive(RuleBatchInsufficient,
			"no usable batch probes (none supplied, empty, or all 5xx)")
	}
	// Same element, opposite fates: caching, flakiness, or
	// a check this model does not capture. Never average.
	// The contradiction must be about one foreign object
	// (review 2026-12-28c): opposite fates of different
	// elements fit per-element enforcement over
	// differently-shared objects — the same-ID discipline
	// the pattern attribution below already applies — so
	// aggregate counts must not veto a decisive pattern.
	sameID := func(a, b map[string]bool) bool {
		for id := range a {
			if b[id] {
				return true
			}
		}
		return false
	}
	if sameID(firstReturnedIDs, firstBlockedIDs) {
		return inconclusive(RuleBatchContradictory,
			"the same foreign element both returned and was blocked in first position across probes")
	}
	if sameID(laterReturnedIDs, laterBlockedWithOwnIDs) {
		return inconclusive(RuleBatchContradictory,
			"the same foreign element both returned and was blocked behind an own element across probes")
	}
	// Reverse pattern (checked later, unchecked first) is
	// not any known model; report it, do not force a label.
	if sameID(firstReturnedIDs, laterBlockedWithOwnIDs) {
		return inconclusive(RuleBatchContradictory,
			"the same foreign element returned in first position but was blocked behind an own element; no known pattern fits")
	}
	if r.OwnReturned == 0 {
		return inconclusive(RuleBatchNoBaseline,
			"no own element ever returned, so batch success itself is unproven and foreign outcomes cannot be interpreted")
	}

	sameForeignBothPositions := false
	sameForeignReturnedBoth := false
	for id := range laterReturnedIDs {
		if firstBlockedIDs[id] {
			sameForeignBothPositions = true
		}
		if firstReturnedIDs[id] {
			sameForeignReturnedBoth = true
		}
	}

	switch {
	case sameForeignBothPositions:
		r.Pattern = PatternFirstElementOnly
		r.Rule = RuleBatchFirstOnly
		r.Reason = "the same foreign element returned behind an own first element but was blocked in first position: ownership is checked on the first element only"
	case r.ForeignLaterReturned > 0 && r.ForeignFirstBlocked > 0:
		return inconclusive(RuleBatchInsufficient,
			"a foreign element leaked behind an own first element and a foreign element was blocked in first position, but no same foreign element was probed in both positions, so first-element-only cannot be distinguished from per-element enforcement over differently-shared objects; re-probe the same foreign ID in both orders")
	case sameForeignReturnedBoth:
		r.Pattern = PatternNoEnforcement
		r.Rule = RuleBatchNoEnforcement
		r.Reason = "the same foreign element returned in both first and later positions: no per-element ownership check"
	case r.ForeignLaterReturned > 0 && r.ForeignFirstReturned > 0:
		return inconclusive(RuleBatchInsufficient,
			"foreign elements leaked in both first and later positions, but no same foreign element was probed in both positions, so no-enforcement cannot be distinguished from legitimately shared objects; re-probe the same foreign ID in both orders")
	case laterBlockedWithOwn:
		r.Pattern = PatternPerElement
		r.Rule = RuleBatchPerElement
		r.Reason = "foreign element was blocked behind an own first element while the own element returned: ownership is checked per element"
	case r.ForeignLaterReturned > 0:
		return inconclusive(RuleBatchInsufficient,
			"a foreign element leaked behind an own first element, but no foreign-first probe was run, so first-element-only cannot be distinguished from no enforcement")
	case r.ForeignFirstReturned > 0:
		return inconclusive(RuleBatchInsufficient,
			"a foreign element leaked in first position, but no mixed own-first probe was run, so the pattern is unproven")
	case r.ForeignFirstBlocked > 0:
		return inconclusive(RuleBatchInsufficient,
			"a foreign element was blocked in first position, but no mixed own-first probe was run, so first-element-only cannot be distinguished from per-element enforcement")
	default:
		return inconclusive(RuleBatchInsufficient,
			"no foreign element outcome was observed in any decisive position; mix own and foreign IDs in both orders")
	}
	return r
}

// refusalStatusWithReturns reports a probe whose status
// refuses the batch (401/403/404) yet whose elements
// claim returns (lane D 2026-12-31): the record is
// inconsistent, so it manufactures no pattern and proves
// no leak. A refusal-status probe with only blocked /
// omitted elements is genuine first-element evidence and
// still counts.
func refusalStatusWithReturns(p BatchProbe) bool {
	switch p.Status {
	case 401, 403, 404:
	default:
		return false
	}
	for _, el := range p.Elements {
		if el.Outcome == OutcomeReturned {
			return true
		}
	}
	return false
}

func anyForeignReturned(probes []BatchProbe) bool {
	for _, p := range probes {
		if p.Status >= 500 || refusalStatusWithReturns(p) {
			continue
		}
		for _, el := range p.Elements {
			if el.Foreign && el.Outcome == OutcomeReturned {
				return true
			}
		}
	}
	return false
}
