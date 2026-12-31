package autorizeimport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
)

// Scoring imported Autorize verdicts against sealed
// ground truth, for the real Autorize benchmark
// preparation. This file runs no tool and claims no
// result; it only compares labels the operator
// already imported (Parse) with labels authored
// before the run.
//
// Honest accounting, by design:
//
//   - "Bypassed!" (positive) on a vulnerable case is a
//     TP; on a safe case an FP. The classic Autorize
//     FPs land here unchanged: a soft-200 error page
//     or intentionally shared data that looks like a
//     bypass is still an FP, however understandable.
//   - "Is enforced!" (negative) on a safe case is a
//     TN; on a vulnerable case an FN.
//   - "Is enforced??" (indeterminate/uncertain) is
//     NEITHER correct NOR an FP NOR a TN/FN. It is
//     counted in its own bucket, split by ground
//     truth, and reported as an uncertain rate. It
//     must never be silently folded into either side
//     to flatter precision or recall.
//   - A ground-truth case with no verdict is Missing,
//     not "enforced": the tool never judged it.
//   - A verdict for a case with no ground truth is
//     Extra: listed, counted, and excluded from every
//     confusion count (scoring it would invent truth).
//
// Two recalls are reported so the uncertain/missing
// handling cannot hide: Recall is TP over ALL
// vulnerable ground-truth cases (uncertain and
// missing vulnerable cases were not found, so they
// stay in the denominator without being mislabelled
// FN), and DecidedRecall is TP/(TP+FN) over decided
// verdicts only. F1 pairs Precision with Recall.
// This deliberately differs from
// benchmanifest.Manifest.ScoreExternal, which folds
// uncertain/missing vulnerable cases into FN; the
// numbers reconcile as
// ScoreExternal.FN == FN + UncertainVulnerable +
// MissingVulnerable.
//
// Ground truth carries no credential fields: the
// struct has none, ParseGroundTruth refuses unknown
// and credential-bearing keys, and errors never echo
// field names or values.

const (
	// MaxGroundTruth caps the label set, matching
	// MaxVerdicts: a benchmark arm is hundreds of
	// cases, not millions.
	MaxGroundTruth = 10000
	// MaxClassLen caps a ground-truth class label
	// ("read-bola", "soft-200", "shared-data", ...).
	MaxClassLen = 64
	// NoClass groups cases whose label carries no
	// class when other cases do.
	NoClass = "(no class)"
)

// GroundTruth is one sealed label. Vulnerable is the
// reportable-exploitable-private truth authored
// before either tool ran. Class is optional
// ("read-bola", "write-bola", "soft-200",
// "shared-data", "function-level", ...); when any
// label carries one, ScoreVerdicts reports a
// per-class breakdown.
type GroundTruth struct {
	CaseID     string `json:"case_id"`
	Vulnerable bool   `json:"vulnerable"`
	Class      string `json:"class,omitempty"`
}

// Confusion is the decided-verdict confusion matrix
// plus the buckets that must not be folded into it.
// Invariants (checked in tests):
//
//	TP+FP+TN+FN+Uncertain == Matched
//	Matched+Missing == Total
//	Uncertain == UncertainVulnerable+UncertainSafe
//	Missing == MissingVulnerable+MissingSafe
//	Total == Vulnerable+Safe
type Confusion struct {
	TP int `json:"tp"`
	FP int `json:"fp"`
	TN int `json:"tn"`
	// FN counts decided negatives ("Is enforced!")
	// on vulnerable cases only. Uncertain and
	// missing vulnerable cases are separate fields,
	// not FN.
	FN int `json:"fn"`

	Uncertain           int `json:"uncertain"`
	UncertainVulnerable int `json:"uncertain_vulnerable"`
	UncertainSafe       int `json:"uncertain_safe"`

	Missing           int `json:"missing"`
	MissingVulnerable int `json:"missing_vulnerable"`
	MissingSafe       int `json:"missing_safe"`

	// Matched is ground-truth cases with a verdict;
	// Total is all ground-truth cases in scope.
	Matched    int `json:"matched"`
	Total      int `json:"total"`
	Vulnerable int `json:"vulnerable"`
	Safe       int `json:"safe"`
}

// Interval is a Wilson score confidence interval
// for a proportion, in [0,1]. Protocol §8 requires
// Wilson 95% CIs for precision/recall at benchmark
// sample sizes: a bare 1.000 on three cases must not
// read as certainty.
type Interval struct {
	Low  float64 `json:"low"`
	High float64 `json:"high"`
}

// wilson95 is the Wilson score interval for x
// successes in n trials at z=1.959964 (95%). Nil
// when n is 0: the proportion itself is undefined
// there, so its interval is too.
func wilson95(x, n int) *Interval {
	if n <= 0 || x < 0 || x > n {
		return nil
	}
	const z = 1.959963984540054
	nf := float64(n)
	prop := float64(x) / nf
	den := 1 + z*z/nf
	centre := (prop + z*z/(2*nf)) / den
	half := z * math.Sqrt(prop*(1-prop)/nf+z*z/(4*nf*nf)) / den
	return &Interval{
		Low:  math.Max(0, centre-half),
		High: math.Min(1, centre+half),
	}
}

// Metrics derived from a Confusion. A nil pointer
// means the denominator was zero: the metric is
// undefined, not 0 and not 1. Precision with no
// positive claims is undefined; precision with
// positive claims that are all wrong is exactly 0,
// and F1 then is exactly 0 too — the worst score
// must not hide behind "n/a".
type Metrics struct {
	// Precision = TP/(TP+FP). Uncertain verdicts are
	// not positive claims, so they enter neither
	// side; their cost is UncertainRate and triage,
	// not precision.
	Precision *float64 `json:"precision"`
	// Recall = TP/Vulnerable over ALL vulnerable
	// ground truth (uncertain/missing included in
	// the denominator: not found is not found).
	Recall *float64 `json:"recall"`
	// DecidedRecall = TP/(TP+FN), decided verdicts
	// only. Reported alongside Recall, never instead
	// of it.
	DecidedRecall *float64 `json:"decided_recall"`
	// F1 is the harmonic mean of Precision and
	// Recall; nil when Precision is undefined (no
	// positive claims) — JSON null, never omitted:
	// absent must not read as 0 downstream. Exactly 0
	// when Precision is 0, even if Recall is undefined
	// (all-safe truth or a safe-only class with a false
	// positive): every claim was wrong, and the worst
	// score must not hide behind recall's n/a.
	F1 *float64 `json:"f1"`
	// Specificity = TN/(TN+FP), decided safe cases.
	Specificity *float64 `json:"specificity"`
	// AccuracyDecided = (TP+TN)/(TP+FP+TN+FN).
	// Uncertain and missing are excluded, which is
	// exactly why it is labelled "decided" and never
	// reported alone.
	AccuracyDecided *float64 `json:"accuracy_decided"`
	// UncertainRate = Uncertain/Matched.
	UncertainRate *float64 `json:"uncertain_rate"`
	// Coverage = Matched/Total.
	Coverage *float64 `json:"coverage"`
	// Wilson 95% CIs for precision (TP/(TP+FP)) and
	// recall (TP/all vulnerable), protocol §8. Nil
	// exactly when the matching ratio is undefined.
	PrecisionWilson95 *Interval `json:"precision_wilson_95"`
	RecallWilson95    *Interval `json:"recall_wilson_95"`
}

// ClassScore is one class's confusion + metrics.
// Extra verdicts have no ground truth and therefore
// no class; they appear only in the overall score.
type ClassScore struct {
	Class string `json:"class"`
	Confusion
	Metrics
}

// UncertainSensitivity is one protocol-§4 treatment
// of the uncertain bucket, reported beside — never
// instead of — the primary score, so the headline
// treatment cannot be chosen after seeing numbers:
//
//   - "triage_flag" (primary): uncertain is a flag
//     requiring human triage. TP/FP/TN/FN are the
//     primary counts; TriageFlags = TP+FP+Uncertain
//     is the operator's review queue.
//   - "excluded": uncertain cases leave every
//     denominator (Recall is then over decided
//     vulnerable cases only, i.e. DecidedRecall).
//   - "as_negative": UncertainVulnerable folds to
//     FN and UncertainSafe to TN.
//
// Missing cases stay missing in all three rows:
// sensitivity varies the uncertain treatment only.
type UncertainSensitivity struct {
	Treatment   string   `json:"treatment"`
	TP          int      `json:"tp"`
	FP          int      `json:"fp"`
	TN          int      `json:"tn"`
	FN          int      `json:"fn"`
	Uncertain   int      `json:"uncertain"`
	TriageFlags int      `json:"triage_flags"`
	Precision   *float64 `json:"precision"`
	Recall      *float64 `json:"recall"`
	F1          *float64 `json:"f1"`
	// FlagsPerTP = TriageFlags/TP; nil when TP=0
	// (undefined, not infinite triage burden).
	FlagsPerTP *float64 `json:"flags_per_tp"`
}

// uncertainSensitivity derives the three §4 rows
// from one confusion. Precision is identical in all
// rows by construction (uncertain is never a
// positive claim); what moves is recall's
// denominator, TN/FN, and the triage queue.
func uncertainSensitivity(c Confusion) []UncertainSensitivity {
	row := func(name string, tp, fp, tn, fn, uncertain, recallDen int) UncertainSensitivity {
		precision := scoreRatio(tp, tp+fp)
		recall := scoreRatio(tp, recallDen)
		r := UncertainSensitivity{
			Treatment: name, TP: tp, FP: fp, TN: tn, FN: fn,
			Uncertain: uncertain, TriageFlags: tp + fp + uncertain,
			Precision: precision, Recall: recall,
		}
		// Same F1 rule as metricsFor: undefined with
		// no positive claims, exactly 0 when every
		// claim is wrong.
		if precision != nil && (recall != nil || *precision == 0) {
			f1 := 0.0
			if recall != nil && *precision+*recall > 0 {
				f1 = 2 * *precision * *recall / (*precision + *recall)
			}
			r.F1 = &f1
		}
		if tp > 0 {
			v := float64(r.TriageFlags) / float64(tp)
			r.FlagsPerTP = &v
		}
		return r
	}
	return []UncertainSensitivity{
		row("triage_flag", c.TP, c.FP, c.TN, c.FN, c.Uncertain, c.Vulnerable),
		row("excluded", c.TP, c.FP, c.TN, c.FN, 0, c.TP+c.FN),
		row("as_negative", c.TP, c.FP, c.TN+c.UncertainSafe,
			c.FN+c.UncertainVulnerable, 0, c.Vulnerable),
	}
}

// BenchmarkScore is the full comparison. MissingIDs
// and ExtraIDs are sorted; Extra verdicts are
// excluded from Confusion. ByClass is sorted by
// class and is empty when no label carries a class.
// UncertainSensitivity always carries the three
// protocol-§4 rows (overall only, not per class).
type BenchmarkScore struct {
	Confusion
	Metrics
	Extra                int                    `json:"extra"`
	MissingIDs           []string               `json:"missing_ids,omitempty"`
	ExtraIDs             []string               `json:"extra_ids,omitempty"`
	ByClass              []ClassScore           `json:"by_class,omitempty"`
	UncertainSensitivity []UncertainSensitivity `json:"uncertain_sensitivity,omitempty"`
}

// MarshalJSON forces the honesty labels on every
// serialised score, hand-built ones included: this
// package scores operator-supplied verdict labels
// against operator-authored ground truth and never
// runs Autorize, so no JSON consumer can read a
// score as a real Autorize result or as authenticated.
func (s BenchmarkScore) MarshalJSON() ([]byte, error) {
	// Lane Y 2026-12-29b: impossible hand-built figures
	// (negative/over-cap counts, ratios outside [0,1],
	// inverted Wilson intervals, duplicate ID lists)
	// are refused, not serialised beside the labels.
	// Partial scores stay serialisable: only values no
	// ScoreVerdicts run could produce are rejected.
	if err := s.validateMarshal(); err != nil {
		return nil, err
	}
	type Alias BenchmarkScore
	return json.Marshal(struct {
		Alias
		LabelsOnly            bool   `json:"labels_only"`
		AutorizeRunByThisTool bool   `json:"autorize_run_by_this_tool"`
		GroundTruthProvenance string `json:"ground_truth_provenance"`
	}{
		Alias:                 Alias(s),
		LabelsOnly:            true,
		AutorizeRunByThisTool: false,
		GroundTruthProvenance: "operator-authored labels supplied to the scorer; " +
			"a seal is a sha256 hash of the label set, not a signature or authenticity",
	})
}

func (s BenchmarkScore) validateMarshal() error {
	badCount := func(n int) bool { return n < 0 || n > MaxGroundTruth }
	badConfusion := func(c Confusion) bool {
		for _, n := range []int{c.TP, c.FP, c.TN, c.FN, c.Uncertain,
			c.UncertainVulnerable, c.UncertainSafe, c.Missing,
			c.MissingVulnerable, c.MissingSafe, c.Matched, c.Total,
			c.Vulnerable, c.Safe} {
			if badCount(n) {
				return true
			}
		}
		// Lane N2 wave3: counts capped alone let
		// TP=6000+FP=6000 serialise a 12000-case
		// score; the decided+uncertain sum is
		// Matched, itself capped by ground truth.
		if c.TP+c.FP+c.TN+c.FN+c.Uncertain > MaxGroundTruth {
			return true
		}
		return false
	}
	badRatio := func(v *float64) bool {
		return v != nil && (math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0 || *v > 1)
	}
	badInterval := func(iv *Interval) bool {
		return iv != nil && (badRatio(&iv.Low) || badRatio(&iv.High) || iv.Low > iv.High)
	}
	badMetrics := func(m Metrics) bool {
		for _, v := range []*float64{m.Precision, m.Recall, m.DecidedRecall,
			m.F1, m.Specificity, m.AccuracyDecided, m.UncertainRate, m.Coverage} {
			if badRatio(v) {
				return true
			}
		}
		return badInterval(m.PrecisionWilson95) || badInterval(m.RecallWilson95)
	}
	if badConfusion(s.Confusion) || badMetrics(s.Metrics) ||
		s.Extra < 0 || s.Extra > MaxVerdicts {
		return fmt.Errorf("autorizeimport: score carries impossible counts or ratios; refusing to serialise")
	}
	for _, cs := range s.ByClass {
		if badConfusion(cs.Confusion) || badMetrics(cs.Metrics) {
			return fmt.Errorf("autorizeimport: per-class score carries impossible counts or ratios; refusing to serialise")
		}
	}
	for _, r := range s.UncertainSensitivity {
		for _, n := range []int{r.TP, r.FP, r.TN, r.FN, r.Uncertain, r.TriageFlags} {
			if n < 0 || n > 3*MaxGroundTruth {
				return fmt.Errorf("autorizeimport: sensitivity row carries impossible counts; refusing to serialise")
			}
		}
		if badRatio(r.Precision) || badRatio(r.Recall) || badRatio(r.F1) ||
			r.FlagsPerTP != nil && (math.IsNaN(*r.FlagsPerTP) ||
				math.IsInf(*r.FlagsPerTP, 0) || *r.FlagsPerTP < 0) {
			return fmt.Errorf("autorizeimport: sensitivity row carries impossible ratios; refusing to serialise")
		}
	}
	// 2026-12-29c: duplicate class/sensitivity rows and
	// ID lists beside disagreeing counts are impossible
	// in a scored result.
	// 2026-12-29d: ratios must agree with the counts
	// beside them (benchmanifest 2026-12-29c rule), for
	// the overall score and every per-class row.
	consistent := func(c Confusion, m Metrics) bool {
		// 2026-12-30 wave2: a stated ratio with a zero
		// denominator is undefined dressed as a value
		// (metricsFor leaves it nil there); refuse it
		// rather than skipping the check.
		close := func(v *float64, num, den int) bool {
			return v == nil || den > 0 &&
				math.Abs(*v-float64(num)/float64(den)) <= 1e-9
		}
		if !close(m.Precision, c.TP, c.TP+c.FP) ||
			!close(m.Recall, c.TP, c.Vulnerable) ||
			!close(m.DecidedRecall, c.TP, c.TP+c.FN) ||
			!close(m.Specificity, c.TN, c.TN+c.FP) ||
			!close(m.AccuracyDecided, c.TP+c.TN, c.TP+c.FP+c.TN+c.FN) ||
			!close(m.UncertainRate, c.Uncertain, c.Matched) ||
			!close(m.Coverage, c.Matched, c.Total) {
			return false
		}
		if m.F1 != nil && c.TP+c.FP == 0 {
			return false // F1 is undefined with no positive claims
		}
		if m.F1 != nil && c.TP+c.FP > 0 {
			p := float64(c.TP) / float64(c.TP+c.FP)
			want := 0.0
			if p > 0 && c.Vulnerable > 0 {
				r := float64(c.TP) / float64(c.Vulnerable)
				want = 2 * p * r / (p + r)
			}
			if math.Abs(*m.F1-want) > 1e-9 {
				return false
			}
		}
		for _, iv := range []struct {
			got *Interval
			den int
		}{{m.PrecisionWilson95, c.TP + c.FP}, {m.RecallWilson95, c.Vulnerable}} {
			if iv.got == nil {
				continue
			}
			if iv.den == 0 {
				return false // interval of an undefined ratio
			}
			want := wilson95(c.TP, iv.den)
			if want == nil || math.Abs(iv.got.Low-want.Low) > 1e-9 ||
				math.Abs(iv.got.High-want.High) > 1e-9 {
				return false
			}
		}
		return true
	}
	if !consistent(s.Confusion, s.Metrics) {
		return fmt.Errorf("autorizeimport: score ratios contradict its counts; refusing to serialise")
	}
	for _, cs := range s.ByClass {
		if !consistent(cs.Confusion, cs.Metrics) {
			return fmt.Errorf("autorizeimport: per-class ratios contradict its counts; refusing to serialise")
		}
	}
	for _, r := range s.UncertainSensitivity {
		if r.Precision != nil && (r.TP+r.FP == 0 ||
			math.Abs(*r.Precision-float64(r.TP)/float64(r.TP+r.FP)) > 1e-9) {
			return fmt.Errorf("autorizeimport: sensitivity precision contradicts its counts; refusing to serialise")
		}
		if r.F1 != nil && r.TP+r.FP == 0 {
			return fmt.Errorf("autorizeimport: sensitivity F1 is undefined with no positive claims; refusing to serialise")
		}
		// Wave10 2026-12-30: recall and F1 recount too,
		// as precision already did. Recall's denominator
		// is at least TP+FN under every treatment
		// (excluded exactly; the others add uncertain/
		// missing vulnerable), and is positive exactly
		// when TP is. F1 is the harmonic mean of the
		// precision the counts imply and the stated
		// recall; with recall unstated it cannot exceed
		// the recall=1 maximum for that precision.
		if r.Recall != nil && ((r.TP == 0) != (*r.Recall <= 1e-9) ||
			r.TP+r.FN > 0 && *r.Recall > float64(r.TP)/float64(r.TP+r.FN)+1e-9) {
			return fmt.Errorf("autorizeimport: sensitivity recall contradicts its counts; refusing to serialise")
		}
		if r.F1 != nil && r.TP+r.FP > 0 {
			p := float64(r.TP) / float64(r.TP+r.FP)
			switch {
			case r.Recall != nil:
				want := 0.0
				if p+*r.Recall > 0 {
					want = 2 * p * *r.Recall / (p + *r.Recall)
				}
				if math.Abs(*r.F1-want) > 1e-9 {
					return fmt.Errorf("autorizeimport: sensitivity F1 contradicts its counts; refusing to serialise")
				}
			case *r.F1 > 2*p/(p+1)+1e-9 || (r.TP > 0 && *r.F1 <= 1e-9):
				return fmt.Errorf("autorizeimport: sensitivity F1 contradicts its counts; refusing to serialise")
			}
		}
		if r.TriageFlags > r.TP+r.FP+r.Uncertain {
			return fmt.Errorf("autorizeimport: sensitivity triage flags exceed its counts; refusing to serialise")
		}
		if r.FlagsPerTP != nil && (r.TP == 0 ||
			math.Abs(*r.FlagsPerTP-float64(r.TriageFlags)/float64(r.TP)) > 1e-9) {
			return fmt.Errorf("autorizeimport: sensitivity flags-per-TP contradicts its counts; refusing to serialise")
		}
	}
	// Lane N2 2026-12-31: ByClass/sensitivity were
	// the unbounded lists, and secret-shaped labels
	// in a hand-built score serialised verbatim
	// beside the honesty labels. ScoreVerdicts can
	// produce at most MaxGroundTruth classes and
	// three treatments, and refuses secret labels.
	if len(s.ByClass) > MaxGroundTruth ||
		len(s.UncertainSensitivity) > 16 {
		return fmt.Errorf("autorizeimport: score lists more classes/treatments than a scored result can hold; refusing to serialise")
	}
	for _, ids := range [][]string{s.MissingIDs, s.ExtraIDs} {
		for _, id := range ids {
			if secretShapedText(id) {
				return fmt.Errorf("autorizeimport: score carries a secret-shaped case ID; refusing to serialise")
			}
		}
	}
	for _, cs := range s.ByClass {
		if secretShapedText(cs.Class) {
			return fmt.Errorf("autorizeimport: score carries a secret-shaped class; refusing to serialise")
		}
	}
	for _, r := range s.UncertainSensitivity {
		if secretShapedText(r.Treatment) {
			return fmt.Errorf("autorizeimport: score carries a secret-shaped treatment; refusing to serialise")
		}
	}
	seenClass := map[string]bool{}
	for _, cs := range s.ByClass {
		// Separator/case-folded duplicates (2026-12-29d),
		// the fold validateGroundTruth already refuses.
		key := normaliseFieldName(cs.Class)
		if seenClass[key] {
			return fmt.Errorf("autorizeimport: score lists a class twice; refusing to serialise")
		}
		seenClass[key] = true
	}
	seenTreatment := map[string]bool{}
	for _, r := range s.UncertainSensitivity {
		if seenTreatment[normaliseFieldName(r.Treatment)] {
			return fmt.Errorf("autorizeimport: score lists a sensitivity treatment twice; refusing to serialise")
		}
		seenTreatment[normaliseFieldName(r.Treatment)] = true
	}
	if len(s.MissingIDs) > 0 && len(s.MissingIDs) != s.Missing ||
		len(s.ExtraIDs) > 0 && len(s.ExtraIDs) != s.Extra {
		return fmt.Errorf("autorizeimport: score ID lists disagree with their counts; refusing to serialise")
	}
	for _, ids := range [][]string{s.MissingIDs, s.ExtraIDs} {
		seen := map[string]bool{}
		for _, id := range ids {
			if seen[foldCaseID(id)] {
				return fmt.Errorf("autorizeimport: score lists a case ID twice; refusing to serialise")
			}
			seen[foldCaseID(id)] = true
		}
	}
	return nil
}

func scoreRatio(num, den int) *float64 {
	if den == 0 {
		return nil
	}
	r := float64(num) / float64(den)
	return &r
}

func metricsFor(c Confusion) Metrics {
	m := Metrics{
		Precision:         scoreRatio(c.TP, c.TP+c.FP),
		Recall:            scoreRatio(c.TP, c.Vulnerable),
		DecidedRecall:     scoreRatio(c.TP, c.TP+c.FN),
		Specificity:       scoreRatio(c.TN, c.TN+c.FP),
		AccuracyDecided:   scoreRatio(c.TP+c.TN, c.TP+c.FP+c.TN+c.FN),
		UncertainRate:     scoreRatio(c.Uncertain, c.Matched),
		Coverage:          scoreRatio(c.Matched, c.Total),
		PrecisionWilson95: wilson95(c.TP, c.TP+c.FP),
		RecallWilson95:    wilson95(c.TP, c.Vulnerable),
	}
	// F1 needs precision; recall may be undefined only
	// when there are no vulnerable cases, which forces
	// TP=0, so a defined precision there is exactly 0
	// (all claims wrong) and F1 is exactly 0 too — the
	// count form 2TP/(2TP+FP+FN) has FP in its
	// denominator. No positive claims (precision nil)
	// stays undefined.
	if m.Precision != nil && (m.Recall != nil || *m.Precision == 0) {
		f1 := 0.0
		if m.Recall != nil && *m.Precision+*m.Recall > 0 {
			f1 = 2 * *m.Precision * *m.Recall / (*m.Precision + *m.Recall)
		}
		m.F1 = &f1
	}
	return m
}

// validClass restricts class labels to the same safe
// charset as case IDs, so a class is always safe to
// print in Markdown/CSV and can never smuggle a URL,
// an email, or a pasted token into a report.
// secretShapedText reports an unmistakable token
// shape in a label (lane N2 2026-12-31): the class
// check, plus the shapes a hand-built score could
// carry in a case ID, class or treatment name into
// Markdown/JSON. Credential-adjacent strata
// ("jwt-none", "token-replay-1") carry none of
// these shapes and stay legal.
func secretShapedText(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "sk-", "sk_live_", "rk_live_",
		"whsec_", "xoxb-", "xoxp-", "xoxa-", "xapp-",
		"xoxs-", "xoxe-", "glpat-", "npm_", "hf_", "ya29.",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if strings.HasPrefix(s, "eyJ") && strings.Contains(s, ".") {
		return true // JWT
	}
	return len(s) >= 20 && (strings.HasPrefix(s, "AKIA") ||
		strings.HasPrefix(s, "ASIA") ||
		strings.HasPrefix(s, "AIza"))
}

func validClass(class string) bool {
	if class == "" || len(class) > MaxClassLen {
		return false
	}
	// Token-shaped classes (lane N 2026-12-31): the
	// charset and credential-word checks let
	// ghp_.../sk-.../AKIA... through, and the class
	// then printed verbatim in per-class reports.
	// Credential-adjacent strata ("jwt-none",
	// "session-fixation") carry none of these shapes
	// and stay legal.
	if secretShapedText(class) {
		return false
	}
	for i, r := range class {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case i > 0 && (r == '.' || r == '_' || r == '-'):
		default:
			return false
		}
	}
	return true
}

// validateGroundTruth checks the label set strictly:
// non-empty, capped, valid unique case IDs (exact or
// case/separator-folded duplicates refused), valid
// classes,
// no credential-shaped class, and no two class
// spellings that differ only by letter case/separator (a
// spreadsheet fold would merge them silently).
func validateGroundTruth(truth []GroundTruth) error {
	if len(truth) == 0 {
		return fmt.Errorf("autorizeimport: no ground-truth labels to score against")
	}
	if len(truth) > MaxGroundTruth {
		return fmt.Errorf("%w: more than %d ground-truth labels", ErrTooLarge, MaxGroundTruth)
	}
	byID := map[string]bool{}
	byFold := map[string]string{}
	classFold := map[string]string{}
	for i, g := range truth {
		if !validCaseID(g.CaseID) {
			return fmt.Errorf("autorizeimport: ground-truth entry %d: %w", i+1, ErrBadCaseID)
		}
		if byID[g.CaseID] {
			return fmt.Errorf("autorizeimport: %w %q in ground truth", ErrDuplicate, g.CaseID)
		}
		if prev, clash := byFold[foldCaseID(g.CaseID)]; clash {
			return fmt.Errorf("autorizeimport: %w: ground-truth case IDs %q and %q differ only by letter case/separator",
				ErrAmbiguous, prev, g.CaseID)
		}
		byID[g.CaseID] = true
		byFold[foldCaseID(g.CaseID)] = g.CaseID
		if g.Class == "" {
			continue
		}
		if isCredentialField(normaliseFieldName(g.Class)) {
			return fmt.Errorf("autorizeimport: ground-truth entry %d: %w", i+1, ErrCredentialField)
		}
		if !validClass(g.Class) {
			return fmt.Errorf("autorizeimport: ground-truth entry %d: invalid class (want 1-%d chars of [A-Za-z0-9._-], starting alphanumeric)",
				i+1, MaxClassLen)
		}
		if prev, clash := classFold[normaliseFieldName(g.Class)]; clash && prev != g.Class {
			return fmt.Errorf("autorizeimport: %w: classes %q and %q differ only by letter case/separator",
				ErrAmbiguous, prev, g.Class)
		}
		classFold[normaliseFieldName(g.Class)] = g.Class
	}
	return nil
}

// validateVerdicts re-checks a Result that may have
// been built by hand instead of by Parse: capped,
// valid unique case IDs, labels in the known
// vocabulary, and any recorded Source must normalise
// to the same label (an inconsistent row is refused,
// not scored on trust).
func validateVerdicts(res Result) error {
	if len(res.Verdicts) > MaxVerdicts {
		return fmt.Errorf("%w: more than %d verdicts", ErrTooLarge, MaxVerdicts)
	}
	byID := map[string]bool{}
	byFold := map[string]string{}
	for i, v := range res.Verdicts {
		if !validCaseID(v.CaseID) {
			return fmt.Errorf("autorizeimport: verdict entry %d: %w", i+1, ErrBadCaseID)
		}
		if byID[v.CaseID] {
			return fmt.Errorf("autorizeimport: %w %q in verdicts", ErrDuplicate, v.CaseID)
		}
		if prev, clash := byFold[foldCaseID(v.CaseID)]; clash {
			return fmt.Errorf("autorizeimport: %w: verdict case IDs %q and %q differ only by letter case/separator",
				ErrAmbiguous, prev, v.CaseID)
		}
		byID[v.CaseID] = true
		byFold[foldCaseID(v.CaseID)] = v.CaseID
		switch v.Label {
		case Positive, Negative, Indeterminate:
		default:
			return fmt.Errorf("autorizeimport: verdict for case %q: %w", v.CaseID, ErrUnknownVerdict)
		}
		if strings.TrimSpace(v.Source) != "" {
			label, _, err := NormaliseVerdict(v.Source)
			if err != nil || label != v.Label {
				return fmt.Errorf("autorizeimport: verdict for case %q: source text disagrees with its label; re-import instead of hand-editing",
					v.CaseID)
			}
		}
	}
	return nil
}

// ScoreVerdicts compares imported verdicts with
// ground-truth labels per case ID. Missing and extra
// cases are reported, never silently dropped or
// scored. An empty verdict set is scorable (every
// case missing, precision undefined); empty ground
// truth is refused.
func ScoreVerdicts(res Result, truth []GroundTruth) (BenchmarkScore, error) {
	if err := validateGroundTruth(truth); err != nil {
		return BenchmarkScore{}, err
	}
	if err := validateVerdicts(res); err != nil {
		return BenchmarkScore{}, err
	}

	verdictByID := make(map[string]string, len(res.Verdicts))
	for _, v := range res.Verdicts {
		verdictByID[v.CaseID] = v.Label
	}
	truthIDs := make(map[string]bool, len(truth))
	anyClass := false
	for _, g := range truth {
		truthIDs[g.CaseID] = true
		if g.Class != "" {
			anyClass = true
		}
	}

	var out BenchmarkScore
	byClass := map[string]*Confusion{}
	classOf := func(g GroundTruth) *Confusion {
		if !anyClass {
			return nil
		}
		name := g.Class
		if name == "" {
			name = NoClass
		}
		c, ok := byClass[name]
		if !ok {
			c = &Confusion{}
			byClass[name] = c
		}
		return c
	}
	// add applies one case to the overall confusion
	// and, when classes exist, to its class bucket,
	// through the same code so they cannot diverge.
	add := func(g GroundTruth, apply func(*Confusion)) {
		apply(&out.Confusion)
		if c := classOf(g); c != nil {
			apply(c)
		}
	}

	for _, g := range truth {
		add(g, func(c *Confusion) {
			c.Total++
			if g.Vulnerable {
				c.Vulnerable++
			} else {
				c.Safe++
			}
		})
		label, ok := verdictByID[g.CaseID]
		if !ok {
			out.MissingIDs = append(out.MissingIDs, g.CaseID)
			add(g, func(c *Confusion) {
				c.Missing++
				if g.Vulnerable {
					c.MissingVulnerable++
				} else {
					c.MissingSafe++
				}
			})
			continue
		}
		add(g, func(c *Confusion) {
			c.Matched++
			switch {
			case label == Indeterminate:
				// Neither correct nor FP/TN/FN.
				c.Uncertain++
				if g.Vulnerable {
					c.UncertainVulnerable++
				} else {
					c.UncertainSafe++
				}
			case label == Positive && g.Vulnerable:
				c.TP++
			case label == Positive:
				c.FP++
			case g.Vulnerable: // Negative on vulnerable
				c.FN++
			default: // Negative on safe
				c.TN++
			}
		})
	}
	for _, v := range res.Verdicts {
		if !truthIDs[v.CaseID] {
			out.ExtraIDs = append(out.ExtraIDs, v.CaseID)
		}
	}
	sort.Strings(out.MissingIDs)
	sort.Strings(out.ExtraIDs)
	out.Extra = len(out.ExtraIDs)
	out.Metrics = metricsFor(out.Confusion)
	out.UncertainSensitivity = uncertainSensitivity(out.Confusion)

	if anyClass {
		names := make([]string, 0, len(byClass))
		for name := range byClass {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			c := *byClass[name]
			out.ByClass = append(out.ByClass, ClassScore{
				Class: name, Confusion: c, Metrics: metricsFor(c),
			})
		}
	}
	return out, nil
}

// ParseGroundTruth parses a JSON array of labels:
//
//	[{"case_id": "...", "vulnerable": true, "class": "read-bola"}]
//
// Strict: size/verdict caps as in Parse, unknown
// fields refused, credential-bearing keys refused
// with ErrCredentialField, "vulnerable" must be
// present and boolean (an absent label must not
// default to safe), duplicate keys in an object
// refused, trailing data refused. Field names and
// values are never echoed in errors.
func ParseGroundTruth(r io.Reader) ([]GroundTruth, error) {
	raw, err := readCapped(r)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, jsonErr(err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("autorizeimport: ground truth must be a JSON array of label objects")
	}
	var out []GroundTruth
	for dec.More() {
		if len(out) >= MaxGroundTruth {
			return nil, fmt.Errorf("%w: more than %d ground-truth labels", ErrTooLarge, MaxGroundTruth)
		}
		entry := len(out) + 1
		where := fmt.Sprintf("ground-truth entry %d", entry)
		tok, err := dec.Token()
		if err != nil {
			return nil, jsonErr(err)
		}
		if delim, ok := tok.(json.Delim); !ok || delim != '{' {
			return nil, fmt.Errorf("autorizeimport: %s: label must be a JSON object", where)
		}
		var g GroundTruth
		haveID, haveVuln, haveClass := false, false, false
		seen := map[string]bool{}
		for dec.More() {
			key, err := nextKey(dec)
			if err != nil {
				return nil, err
			}
			n := normaliseFieldName(key)
			if seen[n] {
				return nil, fmt.Errorf("autorizeimport: %s: duplicate key in label object", where)
			}
			seen[n] = true
			switch {
			case classifyField(key) == fieldCredential:
				return nil, fmt.Errorf("autorizeimport: %s: %w", where, ErrCredentialField)
			case n == "caseid":
				s, err := nextString(dec, where, "case ID")
				if err != nil {
					return nil, err
				}
				g.CaseID, haveID = s, true
			case n == "vulnerable":
				var v any
				if err := dec.Decode(&v); err != nil {
					return nil, jsonErr(err)
				}
				b, ok := v.(bool)
				if !ok {
					return nil, fmt.Errorf("autorizeimport: %s: vulnerable must be true or false", where)
				}
				g.Vulnerable, haveVuln = b, true
			case n == "class":
				s, err := nextString(dec, where, "class")
				if err != nil {
					return nil, err
				}
				g.Class, haveClass = s, true
			default:
				return nil, fmt.Errorf("autorizeimport: %s: unknown field in label object (want case_id, vulnerable, class)", where)
			}
		}
		if _, err := dec.Token(); err != nil { // '}'
			return nil, jsonErr(err)
		}
		if !haveID {
			return nil, fmt.Errorf("autorizeimport: %s: label has no case_id", where)
		}
		if !haveVuln {
			return nil, fmt.Errorf("autorizeimport: %s: label has no vulnerable field; an absent label is not \"safe\"", where)
		}
		_ = haveClass // class is optional
		out = append(out, g)
	}
	if _, err := dec.Token(); err != nil { // ']'
		return nil, jsonErr(err)
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("autorizeimport: trailing data after ground-truth JSON")
		}
		return nil, jsonErr(err)
	}
	if err := validateGroundTruth(out); err != nil {
		return nil, err
	}
	return out, nil
}

// fmtMetric renders a non-ratio metric (flags per
// TP, which legitimately exceeds 1) for the report.
// ScoreVerdicts only produces finite values or nil;
// a hand-built score carrying NaN/Inf or a negative
// figure must not print it as a measured value.
func fmtMetric(m *float64) string {
	if m == nil {
		return "n/a (undefined: denominator 0)"
	}
	if math.IsNaN(*m) || math.IsInf(*m, 0) {
		return "n/a (non-finite)"
	}
	if *m < 0 {
		return "n/a (out of range)"
	}
	return fmt.Sprintf("%.3f", *m)
}

// fmtRatio renders a proportion in [0,1]. Rounding
// must not manufacture an endpoint: 2499/2500 =
// 0.9996 beside FP 1 is "<1.000", never "1.000", and
// a defined 0.0004 beside TP > 0 is ">0.000", never
// "0.000" (the verdictbench rule). Exact endpoints
// stay exact; out-of-range hand-built values are
// n/a, not clamped into a perfect score.
func fmtRatio(m *float64) string {
	if m == nil {
		return "n/a (undefined: denominator 0)"
	}
	if math.IsNaN(*m) || math.IsInf(*m, 0) {
		return "n/a (non-finite)"
	}
	if *m < 0 || *m > 1 {
		return "n/a (out of range)"
	}
	text := fmt.Sprintf("%.3f", *m)
	if *m > 0 && text == "0.000" {
		return ">0.000"
	}
	if *m < 1 && text == "1.000" {
		return "<1.000"
	}
	return text
}

// fmtWilson renders a Wilson interval with the same
// endpoint honesty as fmtRatio, or "" when absent
// (hand-built scores may carry none).
func fmtWilson(iv *Interval) string {
	if iv == nil {
		return ""
	}
	return fmt.Sprintf(" [Wilson 95%% CI %s-%s]",
		fmtRatio(&iv.Low), fmtRatio(&iv.High))
}

func fmtRate(m *float64) string {
	ratio := fmtRatio(m)
	if m == nil || math.IsNaN(*m) || math.IsInf(*m, 0) || *m < 0 || *m > 1 {
		return ratio
	}
	pct := fmt.Sprintf("%.1f%%", *m*100)
	if *m > 0 && pct == "0.0%" {
		pct = ">0.0%"
	}
	if *m < 1 && pct == "100.0%" {
		pct = "<100.0%"
	}
	return fmt.Sprintf("%s (%s)", ratio, pct)
}

// clampConfusion keeps a hand-built score's negative
// counts out of the report, as verdictbench.Text
// clamps its counts; ScoreVerdicts output is already
// non-negative and renders unchanged. Lane Y
// 2026-12-29b: counts also cap at MaxGroundTruth (the
// largest score ScoreVerdicts can produce), so MaxInt
// hand-built counts cannot overflow Markdown
// denominators or sensitivity triage flags negative.
func clampCount(n int) int {
	if n < 0 {
		return 0
	}
	if n > MaxGroundTruth {
		return MaxGroundTruth
	}
	return n
}

func clampConfusion(c Confusion) Confusion {
	clamp := clampCount
	c.TP, c.FP, c.TN, c.FN = clamp(c.TP), clamp(c.FP), clamp(c.TN), clamp(c.FN)
	c.Uncertain = clamp(c.Uncertain)
	c.UncertainVulnerable = clamp(c.UncertainVulnerable)
	c.UncertainSafe = clamp(c.UncertainSafe)
	c.Missing = clamp(c.Missing)
	c.MissingVulnerable = clamp(c.MissingVulnerable)
	c.MissingSafe = clamp(c.MissingSafe)
	c.Matched, c.Total = clamp(c.Matched), clamp(c.Total)
	c.Vulnerable, c.Safe = clamp(c.Vulnerable), clamp(c.Safe)
	return c
}

// mdCell neutralises Markdown injection in the only
// free-text cells Markdown renders (class names and
// case-ID lists). ScoreVerdicts output never needs
// it — classes and IDs pass the strict
// [A-Za-z0-9._-] charset, and NoClass is "(no
// class)" — so scored reports stay byte-identical;
// a hand-built BenchmarkScore cannot forge table
// rows, headings or raw HTML through them.
var mdCellReplacer = strings.NewReplacer(
	`\`, `\\`,
	"|", `\|`,
	"`", "'",
	"<", "&lt;",
	">", "&gt;",
	"\r", " ",
	"\n", " ",
	"\t", " ",
)

func mdCell(s string) string { return mdCellReplacer.Replace(s) }

func mdCellList(ids []string) string {
	// De-duplicated in first-seen order (lane Y
	// 2026-12-29b): ScoreVerdicts ID lists are unique,
	// so a hand-built repeat listed one case twice.
	seen := map[string]bool{}
	var escaped []string
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if secretShapedText(id) {
			// Lane N2: a token pasted as a case ID in
			// a hand-built score must not print.
			escaped = append(escaped, "{redacted}")
			continue
		}
		escaped = append(escaped, mdCell(id))
	}
	return strings.Join(escaped, ", ")
}

// Markdown renders the score as a deterministic
// summary for the benchmark report. Uncertain is
// labelled as neither correct nor a false positive,
// missing as never judged, and extra verdicts as
// excluded; denominators are shown so no metric can
// be quoted without its base. Free-text cells are
// escaped (mdCell) so even a hand-built score cannot
// inject Markdown structure into the report.
func (s BenchmarkScore) Markdown() string {
	c := clampConfusion(s.Confusion)
	// Lane N2 wave2 ratio recount: when ID lists are
	// present, the printed Missing/Extra counts are
	// the deduped list lengths a reader can verify,
	// never a stated count beside a shorter list.
	// Scored results always agree already.
	missingCount, extraCount := c.Missing, clampCount(s.Extra)
	dedupLen := func(ids []string) int {
		seen := map[string]bool{}
		n := 0
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				n++
			}
		}
		return n
	}
	if len(s.MissingIDs) > 0 {
		missingCount = dedupLen(s.MissingIDs)
	}
	if len(s.ExtraIDs) > 0 {
		extraCount = dedupLen(s.ExtraIDs)
	}
	var b strings.Builder
	b.WriteString("## Autorize verdicts vs ground truth\n\n")
	b.WriteString("Labels only: verdict labels supplied by the operator, scored against " +
		"operator-authored ground-truth labels. Autorize was not run by this tool; " +
		"sample or hand-authored labels prove nothing about any tool. A seal, where " +
		"reported, is a sha256 hash of the label set — not a signature and not " +
		"authenticity; it only shows the labels match a seal recorded before the run.\n\n")
	fmt.Fprintf(&b, "Ground truth: %d case(s) (%d vulnerable, %d safe). "+
		"Matched verdicts: %d. Missing: %d. Extra (no ground truth, excluded): %d.\n\n",
		c.Total, c.Vulnerable, c.Safe, c.Matched, missingCount, extraCount)

	b.WriteString("| Outcome | Count | Meaning |\n")
	b.WriteString("|---|---:|---|\n")
	fmt.Fprintf(&b, "| TP | %d | \"Bypassed!\" on a vulnerable case |\n", c.TP)
	fmt.Fprintf(&b, "| FP | %d | \"Bypassed!\" on a safe case (incl. soft-200 / shared-data look-alikes) |\n", c.FP)
	fmt.Fprintf(&b, "| TN | %d | \"Is enforced!\" on a safe case |\n", c.TN)
	fmt.Fprintf(&b, "| FN | %d | \"Is enforced!\" on a vulnerable case |\n", c.FN)
	fmt.Fprintf(&b, "| Uncertain | %d | \"Is enforced??\" — neither correct nor a false positive, and not a TN/FN either (%d on vulnerable, %d on safe) |\n",
		c.Uncertain, c.UncertainVulnerable, c.UncertainSafe)
	fmt.Fprintf(&b, "| Missing | %d | no verdict — never judged, not counted as enforced (%d vulnerable, %d safe) |\n",
		missingCount, c.MissingVulnerable, c.MissingSafe)
	fmt.Fprintf(&b, "| Extra | %d | verdict with no ground-truth case — listed below, excluded from all counts above |\n\n", extraCount)

	// Wilson intervals are recounted from the clamped
	// counts (lane N 2026-12-31): a stated interval
	// narrower than its counts allow (TP=1/FP=1 with a
	// [0.490,0.510] "95% CI") must not print as a
	// measurement. JSON already recounts exactly.
	precisionWilson, recallWilson := s.PrecisionWilson95, s.RecallWilson95
	if precisionWilson != nil {
		precisionWilson = wilson95(c.TP, c.TP+c.FP)
	}
	if recallWilson != nil {
		recallWilson = wilson95(c.TP, c.Vulnerable)
	}
	b.WriteString("| Metric | Value | Denominator |\n")
	b.WriteString("|---|---:|---|\n")
	fmt.Fprintf(&b, "| Precision | %s%s | TP/(TP+FP) = %d/%d |\n",
		fmtRatio(s.Precision), fmtWilson(precisionWilson), c.TP, c.TP+c.FP)
	fmt.Fprintf(&b, "| Recall | %s%s | TP/all vulnerable = %d/%d (uncertain and missing vulnerable cases stay in the denominator: not found) |\n",
		fmtRatio(s.Recall), fmtWilson(recallWilson), c.TP, c.Vulnerable)
	fmt.Fprintf(&b, "| Decided recall | %s | TP/(TP+FN) = %d/%d (decided verdicts only; report alongside recall, never instead of it) |\n",
		fmtRatio(s.DecidedRecall), c.TP, c.TP+c.FN)
	fmt.Fprintf(&b, "| F1 | %s | harmonic mean of precision and recall; exactly 0 when every positive claim is wrong, even if recall is undefined |\n", fmtRatio(s.F1))
	fmt.Fprintf(&b, "| Specificity | %s | TN/(TN+FP) = %d/%d |\n",
		fmtRatio(s.Specificity), c.TN, c.TN+c.FP)
	fmt.Fprintf(&b, "| Accuracy (decided only) | %s | (TP+TN)/(TP+FP+TN+FN) = %d/%d; uncertain/missing excluded |\n",
		fmtRatio(s.AccuracyDecided), c.TP+c.TN, c.TP+c.FP+c.TN+c.FN)
	fmt.Fprintf(&b, "| Uncertain rate | %s | uncertain/matched = %d/%d |\n",
		fmtRate(s.UncertainRate), c.Uncertain, c.Matched)
	fmt.Fprintf(&b, "| Coverage | %s | matched/ground truth = %d/%d |\n\n",
		fmtRate(s.Coverage), c.Matched, c.Total)

	// Protocol §4 sensitivity rows, recomputed from
	// the confusion so even a hand-built score renders
	// rows consistent with its own counts. The primary
	// treatment is triage_flag; the other two are
	// sensitivity analyses, not alternative headlines.
	b.WriteString("### Uncertain sensitivity (protocol §4)\n\n")
	b.WriteString("| Treatment | TP | FP | TN | FN | Uncertain | Triage flags | Precision | Recall | F1 | Flags per TP |\n")
	b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, r := range uncertainSensitivity(c) {
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %s | %s | %s | %s |\n",
			r.Treatment, r.TP, r.FP, r.TN, r.FN, r.Uncertain, r.TriageFlags,
			fmtRatio(r.Precision), fmtRatio(r.Recall), fmtRatio(r.F1),
			fmtMetric(r.FlagsPerTP))
	}
	b.WriteString("\nPrimary treatment is `triage_flag` (uncertain = flag requiring human triage); " +
		"`excluded` drops uncertain from every denominator and `as_negative` folds it to TN/FN. " +
		"Report all three; do not pick the headline treatment after seeing the numbers. " +
		"Missing cases stay missing in every row.\n\n")

	if len(s.ByClass) > 0 {
		b.WriteString("### Per class\n\n")
		b.WriteString("| Class | Total | Vuln | TP | FP | TN | FN | Uncertain | Missing | Precision | Recall | F1 |\n")
		b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
		seenClass := map[string]bool{}
		printedClasses := 0
		for _, cs := range s.ByClass {
			if printedClasses >= MaxGroundTruth {
				break // lane N2: bounded appendix
			}
			printedClasses++
			// Duplicate class rows print once (2026-12-29c).
			if key := normaliseFieldName(cs.Class); seenClass[key] {
				continue
			} else {
				seenClass[key] = true
			}
			cc := clampConfusion(cs.Confusion)
			// Per-class ratios recount from the class
			// counts (lane N 2026-12-31 wave2), as the
			// sensitivity rows already do: stated
			// 1.000 beside TP=0/FP=2 must not print.
			cm := metricsFor(cc)
			classCell := mdCell(cs.Class)
			if secretShapedText(cs.Class) {
				classCell = "{redacted}" // lane N2
			}
			fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d | %d | %s | %s | %s |\n",
				classCell, cc.Total, cc.Vulnerable, cc.TP, cc.FP, cc.TN, cc.FN,
				cc.Uncertain, cc.Missing,
				fmtRatio(cm.Precision), fmtRatio(cm.Recall), fmtRatio(cm.F1))
		}
		b.WriteString("\nPer-class uncertain/missing follow the same rule: neither correct nor a false positive, and never judged respectively.\n\n")
	}

	if len(s.MissingIDs) > 0 {
		fmt.Fprintf(&b, "Missing case IDs: %s\n\n", mdCellList(s.MissingIDs))
	}
	if len(s.ExtraIDs) > 0 {
		fmt.Fprintf(&b, "Extra case IDs (excluded): %s\n\n", mdCellList(s.ExtraIDs))
	}
	b.WriteString("Uncertain verdicts are counted as neither correct nor false positives anywhere above; " +
		"they lower recall only by remaining in its denominator, and their triage cost is the uncertain rate.\n")
	return b.String()
}
