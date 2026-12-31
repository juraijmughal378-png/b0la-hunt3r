// Package differcorpus is the labelled calibration corpus for
// differ's content-type normalisation profiles
// (differ.ProfileJSON/HTML/XML/Form/Text, Week 5 preparation,
// 2026-12-22; see internal/differ/profile.go and
// docs/week5-fp-audit.md).
//
// Each Pair is two synthetic bodies with a ground-truth label:
//
//   - dynamic-only pairs differ only in content a profile is
//     meant to mask (request/trace IDs, ad slots, tracking
//     parameters, server timings, relative times, CSRF tokens,
//     cache-busters, field/attribute order, …) and must compare
//     EQUAL under that profile — a miss is false-positive noise
//     that would drown a real access-control signal;
//   - private-difference pairs differ in object identity or
//     private content (owner, note, balance, recommendations,
//     a canary, presence-vs-absence state, …), usually alongside
//     rotating dynamic content, and must compare DIFFERENT — a
//     miss is a false equality, the dangerous direction: private
//     data of one identity could be waved through as "same body".
//
// Score runs every pair through differ.DiffAs and reports the
// two failure directions separately, overall and per profile,
// so a profile change that trades one direction for the other
// is visible instead of hiding inside a single accuracy number.
//
// The corpus is calibration/triage evidence only, like the
// profiles themselves: passing it does not make a profile
// equality proof-grade, and no pair here is fed to a proof path.
// All bodies are invented; no real account data, credentials or
// lab captures are included. Pure and offline: no I/O, no
// mutation of caller data, deterministic output order.
package differcorpus

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

// Pair kinds. Kind is descriptive; ExpectEqual is the label
// Score judges against.
const (
	KindDynamicOnly       = "dynamic-only"
	KindPrivateDifference = "private-difference"
)

// Pair is one labelled body pair. ContentType is the header
// value that must map to Profile via
// differ.ProfileForContentType, so the corpus also pins the
// content-type routing each pair relies on.
type Pair struct {
	ID          string
	Profile     differ.Profile
	ContentType string
	Kind        string
	A           string
	B           string
	ExpectEqual bool
	Note        string
}

// Result is the scored outcome of one pair.
type Result struct {
	PairID        string
	Profile       differ.Profile
	Kind          string
	ExpectedEqual bool
	ActualEqual   bool
	Pass          bool
	// Differences is how many differences differ.DiffAs
	// reported (0 when it judged the pair equal).
	Differences int
}

// ProfileScore aggregates results for one profile.
// FalseEqual counts pairs labelled expect-different
// (private-difference in a valid corpus) judged equal
// (the dangerous miss); FalseDifferent counts pairs
// labelled expect-equal (dynamic-only) judged different
// (false-positive noise). The direction follows the
// ExpectEqual label, never the descriptive Kind.
// Accuracy is Passed/Total, 0 when Total is 0.
type ProfileScore struct {
	Profile        differ.Profile
	Total          int
	Passed         int
	Failed         int
	FalseEqual     int
	FalseDifferent int
	Accuracy       float64
}

// Report is the whole-corpus scorecard. ByProfile is in
// canonical profile order (json, html, xml, form, text, then
// any other profile alphabetically); Results keep input order;
// Failures is the failing subset of Results, also in input
// order. Accuracy is Passed/Total, 0 for an empty input.
type Report struct {
	Total          int
	Passed         int
	Failed         int
	FalseEqual     int
	FalseDifferent int
	Accuracy       float64
	ByProfile      []ProfileScore
	Results        []Result
	Failures       []Result
}

// Corpus returns a copy of the built-in labelled pairs:
// 86 pairs (JSON 20, HTML 24, XML 12, form 18, text 12),
// half dynamic-only (expect equal) and half
// private-difference (expect different) in each profile.
// The 2026-12-23 residual pairs pin entity spellings,
// text-node whitespace, experiment/hostname fields and the
// form ';' separator, with still-different controls for
// each. Callers may mutate the returned slice freely.
func Corpus() []Pair {
	out := make([]Pair, len(corpus))
	copy(out, corpus)
	return out
}

// ScoreCorpus scores the built-in corpus.
func ScoreCorpus() Report {
	return Score(corpus)
}

// Score judges each pair with differ.DiffAs(pair.Profile, …)
// and aggregates the outcome. The input slice is not mutated.
func Score(pairs []Pair) Report {
	report := Report{Total: len(pairs)}
	byProfile := map[differ.Profile]*ProfileScore{}
	for _, pair := range pairs {
		diff := differ.DiffAs(pair.Profile, pair.A, pair.B)
		result := Result{
			PairID:        pair.ID,
			Profile:       pair.Profile,
			Kind:          pair.Kind,
			ExpectedEqual: pair.ExpectEqual,
			ActualEqual:   diff.Equal,
			Pass:          diff.Equal == pair.ExpectEqual,
			Differences:   len(diff.Differences),
		}
		report.Results = append(report.Results, result)

		score, ok := byProfile[pair.Profile]
		if !ok {
			score = &ProfileScore{Profile: pair.Profile}
			byProfile[pair.Profile] = score
		}
		score.Total++
		if result.Pass {
			report.Passed++
			score.Passed++
			continue
		}
		report.Failed++
		score.Failed++
		report.Failures = append(report.Failures, result)
		if result.ActualEqual {
			// Expected different, judged equal.
			report.FalseEqual++
			score.FalseEqual++
		} else {
			// Expected equal, judged different.
			report.FalseDifferent++
			score.FalseDifferent++
		}
	}
	if report.Total > 0 {
		report.Accuracy = float64(report.Passed) / float64(report.Total)
	}
	for _, score := range byProfile {
		if score.Total > 0 {
			score.Accuracy = float64(score.Passed) / float64(score.Total)
		}
		report.ByProfile = append(report.ByProfile, *score)
	}
	sort.Slice(report.ByProfile, func(i, j int) bool {
		ri, rj := profileRank(report.ByProfile[i].Profile),
			profileRank(report.ByProfile[j].Profile)
		if ri != rj {
			return ri < rj
		}
		return report.ByProfile[i].Profile < report.ByProfile[j].Profile
	})
	return report
}

// profileRank orders the known profiles canonically and any
// other profile after them, alphabetically among themselves
// via the rank tiebreak in the sort comparator below.
func profileRank(profile differ.Profile) int {
	switch profile {
	case differ.ProfileJSON:
		return 0
	case differ.ProfileHTML:
		return 1
	case differ.ProfileXML:
		return 2
	case differ.ProfileForm:
		return 3
	case differ.ProfileText:
		return 4
	case differ.ProfileAuto:
		return 5
	default:
		return 6
	}
}

// Validate checks the structural invariants Score relies on:
// unique non-empty IDs (compared after trimming, so IDs
// differing only by surrounding space collide, and free
// of control/format characters), no duplicated body pair
// under the same profile in either order, a known
// kind consistent with ExpectEqual, non-blank bodies that
// actually differ as raw strings (an identical or
// whitespace-only pair calibrates nothing), and a
// ContentType that routes to the pair's Profile. It does not
// check the labels themselves — that is Score's job, so a
// mislabelled pair fails loudly there instead of being
// rejected here.
func Validate(pairs []Pair) error {
	seen := map[string]bool{}
	type pairKey struct {
		profile differ.Profile
		lo, hi  string
	}
	seenPairs := map[pairKey]string{}
	for _, pair := range pairs {
		// IDs compare folded (lane AP 2026-12-29): case
		// variants and NFC/NFD spellings render as one
		// scorecard identity, so they duplicate like
		// exact repeats.
		id := foldPairID(strings.TrimSpace(pair.ID))
		lo, hi := pair.A, pair.B
		if hi < lo {
			lo, hi = hi, lo
		}
		key := pairKey{pair.Profile, lo, hi}
		switch {
		case id == "":
			return fmt.Errorf("differcorpus: pair with empty ID")
		case !utf8.ValidString(pair.ID) ||
			strings.ContainsRune(pair.ID, '\uFFFD'):
			// Invalid UTF-8 collapses to U+FFFD in every
			// rendering; an ID carrying it (or the
			// replacement character itself) is an encoding
			// artefact, not an identity.
			return fmt.Errorf("differcorpus: pair ID %q is not valid UTF-8 text", pair.ID)
		case seen[id]:
			return fmt.Errorf("differcorpus: duplicate pair ID %q", pair.ID)
		case strings.ContainsFunc(pair.ID, reportUnsafe):
			return fmt.Errorf("differcorpus: pair ID %q carries control or format characters", pair.ID)
		case seenPairs[key] != "":
			// Same bodies under the same profile (in
			// either order) under a second ID double-
			// weights one calibration point in every
			// accuracy figure.
			return fmt.Errorf("differcorpus: pair %q duplicates the bodies of pair %q under the same profile", pair.ID, seenPairs[key])
		case strings.TrimSpace(pair.A) == "" || strings.TrimSpace(pair.B) == "":
			return fmt.Errorf("differcorpus: pair %q has an empty body", pair.ID)
		case pair.A == pair.B:
			return fmt.Errorf("differcorpus: pair %q has identical bodies", pair.ID)
		case pair.Kind == KindDynamicOnly && !pair.ExpectEqual:
			return fmt.Errorf("differcorpus: pair %q is dynamic-only but expects different", pair.ID)
		case pair.Kind == KindPrivateDifference && pair.ExpectEqual:
			return fmt.Errorf("differcorpus: pair %q is private-difference but expects equal", pair.ID)
		case pair.Kind != KindDynamicOnly && pair.Kind != KindPrivateDifference:
			return fmt.Errorf("differcorpus: pair %q has unknown kind %q", pair.ID, pair.Kind)
		case differ.ProfileForContentType(pair.ContentType) != pair.Profile:
			return fmt.Errorf("differcorpus: pair %q content type %q does not route to profile %q",
				pair.ID, pair.ContentType, pair.Profile)
		}
		seen[id] = true
		seenPairs[key] = pair.ID
	}
	return nil
}

// foldPairID folds an ID to the identity a scorecard
// reader sees: lower-cased, combining marks dropped,
// and precomposed Latin letters decomposed to the base
// letters their NFD spelling folds to, so "josé" and
// "jose\u0301" are one ID (lane AP 2026-12-29).
func foldPairID(id string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(id) {
		r = foldRenderedID(r)
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			continue
		}
		if base, ok := latinBase[r]; ok {
			b.WriteString(base)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// foldRenderedID folds spellings that render as the
// same letters — fullwidth, mathematical alphanumeric
// styles, circled letters (lane K wave 4) — so an ID
// in any of them duplicates its plain spelling.
func foldRenderedID(r rune) rune {
	switch {
	case r >= '\uff21' && r <= '\uff3a':
		return 'a' + r - '\uff21'
	case r >= '\uff41' && r <= '\uff5a':
		return 'a' + r - '\uff41'
	case r >= '\uff10' && r <= '\uff19':
		return '0' + r - '\uff10'
	case r >= '\U0001d400' && r <= '\U0001d6a3':
		off := (r - '\U0001d400') % 52
		if off < 26 {
			return 'a' + off
		}
		return 'a' + off - 26
	case r >= '\U0001d7ce' && r <= '\U0001d7ff':
		return '0' + (r-'\U0001d7ce')%10
	case r >= '\u24b6' && r <= '\u24cf':
		return 'a' + r - '\u24b6'
	case r >= '\u24d0' && r <= '\u24e9':
		return 'a' + r - '\u24d0'
	}
	return r
}

var latinBase = map[rune]string{
	'à': "a", 'á': "a", 'â': "a", 'ã': "a", 'ä': "a", 'å': "a",
	'æ': "ae", 'ç': "c", 'è': "e", 'é': "e", 'ê': "e", 'ë': "e",
	'ì': "i", 'í': "i", 'î': "i", 'ï': "i", 'ð': "d", 'ñ': "n",
	'ò': "o", 'ó': "o", 'ô': "o", 'õ': "o", 'ö': "o", 'ø': "o",
	'œ': "oe", 'ù': "u", 'ú': "u", 'û': "u", 'ü': "u",
	'ý': "y", 'þ': "th", 'ÿ': "y", 'ß': "ss", 'ł': "l", 'đ': "d",
}

// reportUnsafe reports whether r can forge or reorder
// scorecard text: control characters (including the C1
// range), bidi/zero-width format characters, and the
// Unicode line/paragraph separators. Invisible
// characters outside Cf count too (lane K 2026-12-31,
// mirroring soft200corpus): variation selectors, the
// combining grapheme joiner, Khmer/Mongolian inherent
// marks, Hangul fillers and the braille blank render as
// nothing, so an ID carrying one prints identically to
// the same ID without it.
func reportUnsafe(r rune) bool {
	switch {
	case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
		return true
	case r == '\u2028' || r == '\u2029' || r == '\u034f':
		return true
	case r >= '\u17b4' && r <= '\u17b5':
		return true
	case r >= '\u180b' && r <= '\u180d' || r == '\u180f':
		return true
	case r == '\u115f' || r == '\u1160' ||
		r == '\u3164' || r == '\uffa0' || r == '\u2800':
		return true
	case r >= '\ufe00' && r <= '\ufe0f':
		return true
	case r >= '\U000e0000' && r <= '\U000e01ef':
		return true
	}
	return false
}

// Summary renders the report as a short deterministic
// scorecard, one line per profile plus the total. Failure
// directions are spelled out, never folded into accuracy.
// Caller-supplied IDs, profiles and kinds are flattened
// to one line first (wave8B): a newline or terminal
// escape in any of them must not forge extra scorecard
// lines or rewrite the line above.
func (r Report) Summary() string {
	// A hand-built Report can carry impossible figures
	// (passed > total, accuracy 2.5, negative failure
	// counts); render the clamped shape Score would
	// have produced, deriving accuracy from the counts
	// rather than trusting the stored field.
	clampLine := func(total, passed, falseEqual, falseDifferent int) (int, int, float64, int, int) {
		if total < 0 {
			total = 0
		}
		passed = min(max(passed, 0), total)
		// The two failure directions together cannot
		// exceed the failures (2026-12-28): clamping
		// each to Total alone rendered 1 false-equal
		// AND 1 false-different for a single pair.
		failures := total - passed
		falseEqual = min(max(falseEqual, 0), failures)
		falseDifferent = min(max(falseDifferent, 0), failures-falseEqual)
		accuracy := 0.0
		if total > 0 {
			accuracy = float64(passed) / float64(total)
		}
		return total, passed, accuracy, falseEqual, falseDifferent
	}
	var out strings.Builder
	total, passed, accuracy, falseEqual, falseDifferent :=
		clampLine(r.Total, r.Passed, r.FalseEqual, r.FalseDifferent)
	fmt.Fprintf(&out, "differ corpus: %d/%d passed (accuracy %.3f), %d false-equal, %d false-different\n",
		passed, total, accuracy, falseEqual, falseDifferent)
	profileBudget := total
	for _, score := range r.ByProfile {
		t, p, a, fe, fd := clampLine(score.Total, score.Passed, score.FalseEqual, score.FalseDifferent)
		// Profile lines share the headline budget
		// (lane K wave 2): profiles summing past the
		// total clamp instead of rendering 12/12
		// under a 1/1 headline.
		if t > profileBudget {
			t, p, a, fe, fd = clampLine(profileBudget, p, fe, fd)
		}
		profileBudget -= t
		fmt.Fprintf(&out, "  %-4s %d/%d passed (accuracy %.3f), %d false-equal, %d false-different\n",
			oneLine(string(score.Profile)), p, t, a, fe, fd)
	}
	// The FAIL lines obey the same clamped headline
	// (2026-12-29): at most Total-Passed of them, and
	// only entries that actually failed (expected and
	// actual disagree). A hand-built Failures list must
	// not print failures the headline just clamped
	// away, or a "FAIL" whose sides agree.
	failLines := total - passed
	for _, failure := range r.Failures {
		if failLines == 0 {
			break
		}
		if failure.ExpectedEqual == failure.ActualEqual {
			continue
		}
		failLines--
		fmt.Fprintf(&out, "  FAIL %s (%s, %s): expected equal=%v, got equal=%v\n",
			oneLine(failure.PairID), oneLine(string(failure.Profile)),
			oneLine(failure.Kind),
			failure.ExpectedEqual, failure.ActualEqual)
	}
	// One-direction corpus (lane K 2026-12-31): an
	// accuracy over only expect-equal pairs says
	// nothing about false equality, and vice versa, so
	// the scorecard names the untested direction
	// instead of reading as full calibration. Judged
	// from Results only when they cover the headline
	// total; a hand-built report without them makes
	// no direction claim.
	if total > 0 && passed == total && len(r.Results) >= total {
		expectEqual, expectDifferent := false, false
		for _, result := range r.Results {
			if result.ExpectedEqual {
				expectEqual = true
			} else {
				expectDifferent = true
			}
		}
		switch {
		case expectEqual && !expectDifferent:
			out.WriteString("  note: no expect-different pairs; false-equal direction untested\n")
		case expectDifferent && !expectEqual:
			out.WriteString("  note: no expect-equal pairs; false-different direction untested\n")
		}
	}
	return out.String()
}

// oneLine replaces every report-unsafe character
// (control, bidi/zero-width format, line/paragraph
// separators) with a space, so a caller-supplied string
// interpolated into Summary stays on its own line and
// cannot inject terminal escapes or reorder text.
// Invalid UTF-8 becomes U+FFFD via Map.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if reportUnsafe(r) {
			return ' '
		}
		return r
	}, s)
}
