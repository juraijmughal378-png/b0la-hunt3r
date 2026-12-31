// Package verdictbench is the calibration harness that
// runs BOTH verdict styles over identical cases: the
// Autorize-equivalent similarity baseline
// (reimplementation — not Autorize, not Burp;
// internal/similarity) and B0LA-HUNT3R's deterministic
// oracle (internal/oracle, second-clean-run reportable
// bar included). It is the offline, synthetic half of
// the Week 6 benchmark protocol (2026-12-16): the live
// crAPI/Juice Shop run against real Burp + Autorize has
// not been run (no Burp in this environment) and no
// number produced here is a live-lab or field result.
//
// Scoring follows the protocol (§4):
//
//   - Ground truth per case is "exploitable private
//     BOLA, reportable" vs not. Public-by-design,
//     reflected-input, field-stripped, shared-cache and
//     public-access shapes are not reportable BOLA, so
//     flagging them is a false positive for the
//     similarity baseline and an indeterminate (never a
//     finding) for the oracle.
//   - Similarity primary analysis counts "Is enforced??"
//     as a flag requiring human triage. Sensitivity rows
//     report it excluded and as negative, and the bypass
//     threshold at 0.75 / 0.95.
//   - Oracle positive means reportable only: CONFIRMED
//     on two clean runs. INCONCLUSIVE is its own bucket,
//     never a finding and never silently a true negative.
//   - Precision is TP/(TP+FP); recall is TP over all
//     ground-truth vulnerable cases. The built-in corpus
//     is adversarially weighted (public/reflected shapes
//     are deliberately over-represented, per protocol
//     §9), so corpus precision is not field precision.
//
// Timing covers judging only (corpus construction and
// file I/O excluded), repeated for stability; verdicts
// must be identical every iteration or the run errors,
// because both judges are deterministic by design.
package verdictbench

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
)

// MaxIterations caps the timing loop, mirroring
// internal/bench.
const MaxIterations = 10000

// MaxCases caps the corpus, matching the verdict /
// manifest caps in autorizeimport and benchmanifest:
// a benchmark arm is hundreds of cases, and the
// timing loop multiplies cases by iterations.
const MaxCases = 10000

// MaxCaseIDRunes caps a case ID, matching the
// 128-char ID cap in the manifest/verdict importers.
const MaxCaseIDRunes = 128

// DefaultIterations is the CLI timing repetition count.
const DefaultIterations = 200

// Case is one benchmark case: the same owner/cross
// response pair judged by both tools. Oracle carries
// the proof context a real run would have (canary
// registry, private values, baselines, controls); Fresh,
// when set, is the cache-busted fresh-session replay
// used by oracle.ClassifyCache. The second clean run is
// the same recorded cross response judged again — on
// recorded shapes that models determinism, not a live
// re-request, and reports say so.
type Case struct {
	ID         string
	Shape      string
	Vulnerable bool // ground truth: reportable exploitable-private BOLA
	Owner      similarity.Response
	Cross      similarity.Response
	Oracle     oracle.Input
	Fresh      *oracle.Input
	Note       string
}

// Metrics is one confusion matrix. Indeterminate counts
// verdicts that were neither positive nor negative; in
// the similarity primary analysis those verdicts are
// also counted in TP/FP (they cost triage), so the
// columns overlap by design and Text says so.
type Metrics struct {
	TruePositives  int
	FalsePositives int
	FalseNegatives int
	TrueNegatives  int
	Indeterminate  int
	Precision      *float64
	Recall         *float64
	F1             *float64
	FlagsPerTP     *float64
	// Wilson 95% CIs for precision and recall
	// (protocol §8: small N, no bare point estimate
	// reading as certainty). Nil exactly when the
	// matching ratio is undefined.
	PrecisionWilson95 *Interval
	RecallWilson95    *Interval
}

// Interval is a Wilson score confidence interval
// for a proportion, in [0,1].
type Interval struct {
	Low  float64
	High float64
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

// CaseResult is the per-case appendix row.
type CaseResult struct {
	ID               string
	Shape            string
	Vulnerable       bool
	Similarity       similarity.Result
	OracleVerdict    oracle.Verdict
	OracleRule       string
	OracleClass      oracle.Class
	OracleReportable bool
}

// SensitivityRow is one alternative scoring of the
// similarity baseline.
type SensitivityRow struct {
	Label   string
	Metrics Metrics
}

// Report is one harness run. Counts are deterministic
// for the same corpus; elapsed times are local to the
// machine and run.
type Report struct {
	Cases             []CaseResult
	CorpusSize        int
	VulnerableCount   int
	Iterations        int
	Similarity        Metrics
	Oracle            Metrics
	Sensitivity       []SensitivityRow
	SimilarityElapsed time.Duration
	OracleElapsed     time.Duration
}

// Clock supplies the current time; tests inject a fake.
type Clock func() time.Time

type outcomeClass int

const (
	classNegative outcomeClass = iota
	classPositive
	classIndeterminate
)

type outcome struct {
	vulnerable bool
	class      outcomeClass
}

// treatment selects how indeterminate verdicts score.
type treatment int

const (
	// treatIndeterminateAsFlag: protocol primary for
	// the similarity baseline (triage burden).
	treatIndeterminateAsFlag treatment = iota
	// treatIndeterminateSeparate: oracle scoring;
	// indeterminate is its own bucket.
	treatIndeterminateSeparate
	// treatIndeterminateExcluded: sensitivity row.
	treatIndeterminateExcluded
	// treatIndeterminateAsNegative: sensitivity row.
	treatIndeterminateAsNegative
)

func score(outcomes []outcome, treat treatment) Metrics {
	var m Metrics
	vulnerableScored := 0
	for _, o := range outcomes {
		if o.class == classIndeterminate {
			m.Indeterminate++
		}
		positive := o.class == classPositive ||
			(o.class == classIndeterminate && treat == treatIndeterminateAsFlag)
		switch {
		case o.class == classIndeterminate && treat == treatIndeterminateExcluded:
			// Not scored at all.
		case o.class == classIndeterminate && treat == treatIndeterminateSeparate:
			if o.vulnerable {
				vulnerableScored++
			}
		case o.vulnerable && positive:
			m.TruePositives++
			vulnerableScored++
		case o.vulnerable:
			m.FalseNegatives++
			vulnerableScored++
		case positive:
			m.FalsePositives++
		default:
			m.TrueNegatives++
		}
	}
	if m.TruePositives+m.FalsePositives > 0 {
		p := float64(m.TruePositives) / float64(m.TruePositives+m.FalsePositives)
		m.Precision = &p
	}
	if vulnerableScored > 0 {
		r := float64(m.TruePositives) / float64(vulnerableScored)
		m.Recall = &r
	}
	// F1 is exactly 0 when every positive claim is
	// wrong (precision 0), even if recall is undefined
	// (all-safe corpus): the worst score must not hide
	// behind recall's n/a — the autorizeimport /
	// benchmanifest rule. It stays nil only when
	// precision itself is undefined (no positive
	// claims at all).
	if m.Precision != nil && (m.Recall != nil || *m.Precision == 0) {
		f := 0.0
		if m.Recall != nil && *m.Precision+*m.Recall > 0 {
			f = 2 * *m.Precision * *m.Recall / (*m.Precision + *m.Recall)
		}
		m.F1 = &f
	}
	m.PrecisionWilson95 = wilson95(m.TruePositives, m.TruePositives+m.FalsePositives)
	m.RecallWilson95 = wilson95(m.TruePositives, vulnerableScored)
	if m.TruePositives > 0 {
		// Flags are the triage queue: positive claims
		// plus indeterminates a human must review, as
		// benchmanifest/autorizeimport count them. The
		// similarity primary already folds indeterminate
		// into TP/FP, and the excluded/as-negative
		// sensitivity rows carry no indeterminate queue;
		// only the oracle's separate bucket adds here,
		// or its flags/TP would print 1.000 beside a
		// queue of indeterminate verdicts.
		flags := m.TruePositives + m.FalsePositives
		if treat == treatIndeterminateSeparate {
			flags += m.Indeterminate
		}
		f := float64(flags) / float64(m.TruePositives)
		m.FlagsPerTP = &f
	}
	return m
}

func similarityClass(r similarity.Result) outcomeClass {
	switch r.Verdict {
	case similarity.Bypassed:
		return classPositive
	case similarity.NotBypassed:
		return classNegative
	default:
		// EnforcedUnknown, and any verdict outside the
		// known vocabulary: indeterminate, never
		// silently a true/false negative.
		return classIndeterminate
	}
}

// judgeOracle runs the full oracle bar for one case:
// plain judge, cache classification when a fresh replay
// exists, then the second-clean-run reportable check.
func judgeOracle(c Case) oracle.Decision {
	decide := func() oracle.Decision {
		d := oracle.Judge(c.Oracle)
		if c.Fresh != nil {
			d = oracle.ClassifyCache(d, oracle.Judge(*c.Fresh))
		}
		return d
	}
	return oracle.ConfirmTwice(decide(), decide())
}

func oracleClass(d oracle.Decision) outcomeClass {
	switch {
	case d.Reportable && d.Verdict == oracle.Confirmed:
		return classPositive
	case d.Verdict == oracle.NotConfirmed:
		return classNegative
	case d.Verdict == oracle.Confirmed:
		// Confirmed but not reportable (downgraded):
		// a decided non-finding, as before.
		return classNegative
	default:
		// Inconclusive, and any verdict outside the
		// known vocabulary: indeterminate, never
		// silently a true/false negative.
		return classIndeterminate
	}
}

// Run judges every case with both tools, times each
// judge over iterations repetitions, and scores the
// results. cfg is the frozen similarity configuration;
// sensitivity rows vary it without retuning the primary.
func Run(cases []Case, cfg similarity.Config, iterations int, now Clock) (Report, error) {
	if len(cases) == 0 {
		return Report{}, errors.New("no cases to benchmark")
	}
	if len(cases) > MaxCases {
		return Report{}, fmt.Errorf("too many cases (%d > %d cap)", len(cases), MaxCases)
	}
	if iterations < 1 || iterations > MaxIterations {
		return Report{}, fmt.Errorf("iterations must be between 1 and %d, got %d", MaxIterations, iterations)
	}
	flagger, err := similarity.New(cfg)
	if err != nil {
		return Report{}, err
	}
	seen := map[string]bool{}
	for _, c := range cases {
		if secretLabel(c.ID) {
			// Never echo it (lane N 2026-12-31 wave2):
			// duplicate/divergence errors quote case
			// IDs, so a token pasted as an ID leaked
			// into logs before Text ever redacted it.
			return Report{}, errors.New("case ID is secret-shaped; IDs are labels, never secrets")
		}
		if c.ID == "" || !utf8.ValidString(c.ID) ||
			utf8.RuneCountInString(c.ID) > MaxCaseIDRunes ||
			strings.ContainsFunc(c.ID, unicode.IsSpace) ||
			strings.ContainsFunc(c.ID, reportUnsafe) {
			return Report{}, fmt.Errorf("case ID %q is empty, over %d runes, carries whitespace/control characters, or is not valid UTF-8", c.ID, MaxCaseIDRunes)
		}
		// Exact duplicates, plus homoglyph spellings of
		// the same ID ("cаse-1" with a Cyrillic а is
		// visually the same report row, so counting both
		// double-counts one displayed unit). Case-
		// differing IDs stay distinct (wave 28).
		if seen[foldConfusable(c.ID)] {
			return Report{}, fmt.Errorf("duplicate case ID %q", c.ID)
		}
		seen[foldConfusable(c.ID)] = true
		// Both judges must score the identical case
		// (review 2026-12-28): the oracle replay is the
		// same cross response the similarity pair
		// carries, and a stated owner baseline is the
		// owner response's status (0 = unknown). A
		// divergent pair manufactures one tool's TP
		// beside the other's FN from two different
		// responses. Fresh is exempt: it is by design a
		// different, cache-busted replay. Bodies are
		// never echoed in the error.
		if c.Oracle.Replay.Exchange.Status != c.Cross.Status ||
			c.Oracle.Replay.Exchange.ResponseBody != c.Cross.Body {
			return Report{}, fmt.Errorf(
				"case %q: oracle replay diverges from similarity cross response", c.ID)
		}
		if c.Oracle.OwnerStatus != 0 &&
			c.Oracle.OwnerStatus != c.Owner.Status {
			return Report{}, fmt.Errorf(
				"case %q: oracle owner status diverges from owner response", c.ID)
		}
	}
	if now == nil {
		now = time.Now
	}

	// First pass: the scored verdicts.
	results := make([]CaseResult, len(cases))
	simOutcomes := make([]outcome, len(cases))
	oracleOutcomes := make([]outcome, len(cases))
	vulnerable := 0
	for i, c := range cases {
		sim := flagger.Flag(c.Owner, c.Cross)
		dec := judgeOracle(c)
		results[i] = CaseResult{
			ID: c.ID, Shape: c.Shape, Vulnerable: c.Vulnerable,
			Similarity: sim, OracleVerdict: dec.Verdict,
			OracleRule: dec.Rule, OracleClass: dec.Class,
			OracleReportable: dec.Reportable,
		}
		simOutcomes[i] = outcome{c.Vulnerable, similarityClass(sim)}
		oracleOutcomes[i] = outcome{c.Vulnerable, oracleClass(dec)}
		if c.Vulnerable {
			vulnerable++
		}
	}

	// Timing passes: identical work, verdicts checked
	// for drift every iteration.
	start := now()
	for n := 0; n < iterations; n++ {
		for i, c := range cases {
			if got := flagger.Flag(c.Owner, c.Cross); got.Verdict != results[i].Similarity.Verdict {
				return Report{}, fmt.Errorf("similarity verdict drifted on case %q; the baseline must be deterministic", c.ID)
			}
		}
	}
	simElapsed := clampElapsed(now().Sub(start))

	start = now()
	for n := 0; n < iterations; n++ {
		for i, c := range cases {
			if got := judgeOracle(c); got.Verdict != results[i].OracleVerdict || got.Reportable != results[i].OracleReportable {
				return Report{}, fmt.Errorf("oracle verdict drifted on case %q; the oracle must be deterministic", c.ID)
			}
		}
	}
	oracleElapsed := clampElapsed(now().Sub(start))

	report := Report{
		Cases:             results,
		CorpusSize:        len(cases),
		VulnerableCount:   vulnerable,
		Iterations:        iterations,
		Similarity:        score(simOutcomes, treatIndeterminateAsFlag),
		Oracle:            score(oracleOutcomes, treatIndeterminateSeparate),
		SimilarityElapsed: simElapsed,
		OracleElapsed:     oracleElapsed,
	}

	// Sensitivity rows (protocol §4/§5): indeterminate
	// handling, then bypass thresholds 0.75 / 0.95 with
	// the primary indeterminate treatment.
	report.Sensitivity = append(report.Sensitivity,
		SensitivityRow{"similarity, indeterminate excluded", score(simOutcomes, treatIndeterminateExcluded)},
		SensitivityRow{"similarity, indeterminate as negative", score(simOutcomes, treatIndeterminateAsNegative)},
	)
	for _, threshold := range []float64{0.75, 0.95} {
		alt := cfg
		alt.BypassThreshold = threshold
		altFlagger, err := similarity.New(alt)
		if err != nil {
			// A valid primary config can make a sensitivity
			// threshold unscoreable (not-bypassed threshold at
			// or above it); skip that row, never fail the run.
			continue
		}
		altOutcomes := make([]outcome, len(cases))
		for i, c := range cases {
			altOutcomes[i] = outcome{c.Vulnerable, similarityClass(altFlagger.Flag(c.Owner, c.Cross))}
		}
		report.Sensitivity = append(report.Sensitivity, SensitivityRow{
			fmt.Sprintf("similarity, bypass threshold %.2f", threshold),
			score(altOutcomes, treatIndeterminateAsFlag),
		})
	}
	return report, nil
}

// clampElapsed keeps a backwards-stepping injected clock
// from reporting negative judging time.
func clampElapsed(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	// Lane N2 2026-12-31: a hand-built MaxInt64
	// elapsed printed as billions of ms. Judging is
	// bounded by the case/iteration caps; a day is
	// a generous ceiling no real run approaches.
	if d > 24*time.Hour {
		return 24 * time.Hour
	}
	return d
}

// confusableFold maps Cyrillic/Greek look-alike
// letters onto the Latin letter they impersonate,
// preserving case so case-differing IDs stay
// distinct while homoglyph duplicates collide.
var confusableFold = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
	'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's',
	'һ': 'h', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't',
	'в': 'b', 'α': 'a', 'ε': 'e', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'υ': 'u', 'χ': 'x', 'ι': 'i', 'κ': 'k',
	'ν': 'v', 'ω': 'w', 'А': 'A', 'В': 'B', 'Е': 'E',
	'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P',
	'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ј': 'J',
	'Ѕ': 'S', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H',
	'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O',
	'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
}

func foldConfusable(s string) string {
	return strings.Map(func(r rune) rune {
		// Lane N2 wave2: full-width spellings and
		// combining marks are the same displayed ID.
		if r >= '\uff01' && r <= '\uff5e' {
			r -= 0xfee0
		}
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			return -1
		}
		if folded, ok := confusableFold[r]; ok {
			return folded
		}
		return r
	}, s)
}

// reportUnsafe reports whether r can forge or reorder
// report text: control characters (ASCII and the C1
// range U+0080–U+009F, which includes NEL and CSI),
// bidi/zero-width format characters, and the Unicode
// line/paragraph separators U+2028/U+2029. The earlier
// r < 0x20 || r == 0x7f check missed the C1 range and
// the separators entirely.
func reportUnsafe(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
		r == '\u2028' || r == '\u2029'
}

// secretLabel reports a token-shaped label (lane N
// 2026-12-31): Run refuses whitespace/control in case
// IDs but a token pasted as an ID or sensitivity
// label printed verbatim in Text. Such labels render
// as {redacted}; ordinary IDs are untouched.
func secretLabel(s string) bool {
	lower := strings.ToLower(s)
	if strings.Contains(s, "@") {
		return true
	}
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
		return true // JWT (lane N2 2026-12-31)
	}
	return len(s) >= 20 && (strings.HasPrefix(s, "AKIA") ||
		strings.HasPrefix(s, "ASIA") ||
		strings.HasPrefix(s, "AIza"))
}

func redactSecretLabel(s string) string {
	if secretLabel(s) {
		return "{redacted}"
	}
	return foldControls(s)
}

// foldControls replaces control characters so a hostile
// case ID or label cannot forge report lines or escapes.
func foldControls(s string) string {
	return strings.Map(func(r rune) rune {
		if reportUnsafe(r) {
			return ' '
		}
		return r
	}, s)
}

// formatMetric renders a metric clamped to the range Run
// can produce ([0,1] ratios; flags/TP bounded by int counts),
// so a hand-built Metrics cannot render impossible figures.
// Undefined (nil/NaN/Inf) renders "n/a", never 0 or 1.
// Rounding must not manufacture an endpoint either:
// precision 2499/2500 = 0.9996 printed as "1.000" beside
// FP 1, and a defined 0.0004 printed as "0.000" beside
// TP > 0 — those render "<1.000" and ">0.000". Exact
// endpoints (and clamped hand-built figures) are unchanged.
func formatMetric(v *float64, lo, hi float64) string {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) {
		return "n/a"
	}
	clamped := math.Min(hi, math.Max(lo, *v))
	text := fmt.Sprintf("%.3f", clamped)
	if clamped > lo && text == fmt.Sprintf("%.3f", lo) {
		return ">" + text
	}
	if clamped < hi && text == fmt.Sprintf("%.3f", hi) {
		return "<" + text
	}
	return text
}

// formatSimilarity renders a per-case similarity at three
// decimals, widening precision when rounding would move
// the printed value onto a frozen protocol threshold
// (0.85/0.50) or an endpoint it did not reach: a real
// 0.8496 beside "Is enforced??" must not print as the
// 0.850 bypass threshold, and 0.9996 must not print as
// identical-body 1.000.
func formatSimilarity(v float64) string {
	v = clampSimilarity(v)
	for dp := 3; dp <= 12; dp++ {
		text := fmt.Sprintf("%.*f", dp, v)
		printed, err := strconv.ParseFloat(text, 64)
		if err != nil {
			break
		}
		if v > 0 && printed == 0 || v < 1 && printed == 1 {
			continue
		}
		sameSide := true
		for _, threshold := range []float64{0.85, 0.50} {
			if (printed < threshold) != (v < threshold) ||
				(printed == threshold) != (v == threshold) {
				sameSide = false
			}
		}
		if sameSide {
			return text
		}
	}
	return fmt.Sprintf("%.12f", v)
}

// clampSimilarity keeps a hand-built per-case similarity in
// its documented [0,1] range; NaN renders as 0.
func clampSimilarity(v float64) float64 {
	if math.IsNaN(v) {
		return 0
	}
	return math.Min(1, math.Max(0, v))
}

func clampCount(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

func formatWilson(iv *Interval) string {
	if iv == nil {
		return ""
	}
	return fmt.Sprintf(" [Wilson 95%% CI %s-%s]",
		formatMetric(&iv.Low, 0, 1), formatMetric(&iv.High, 0, 1))
}

// metricsLine renders one metrics row with counts
// bounded by the corpus they were scored over (lane Y
// 2026-12-29b): a hand-built Report printed TP 999
// beside "cases: 1". Every count in a real run is at
// most the corpus size, indeterminate included.
func metricsLine(label string, m Metrics, corpus, vulnerable int) string {
	bounded := func(n int) int {
		if n = clampCount(n); n > corpus {
			return corpus
		}
		return n
	}
	tp, fp := bounded(m.TruePositives), bounded(m.FalsePositives)
	fn, tn := bounded(m.FalseNegatives), bounded(m.TrueNegatives)
	ind := bounded(m.Indeterminate)
	// Ratios must agree with the counts beside them
	// (2026-12-29d): an in-range stated precision is
	// derived from TP/FP, an in-range recall/flags-per-TP
	// the counts refute renders n/a, and F1 follows from
	// the precision/recall actually rendered. Out-of-range
	// stated figures keep the pinned clamping behaviour
	// (wave19BA): they are impossible figures, not claims.
	finite := func(v *float64) bool {
		return v != nil && !math.IsNaN(*v) && !math.IsInf(*v, 0)
	}
	var precision, recall, f1, flagsPerTP *float64
	switch {
	case finite(m.Precision) && (*m.Precision < 0 || *m.Precision > 1):
		precision = m.Precision // clamped by formatMetric
	case tp+fp > 0:
		p := float64(tp) / float64(tp+fp)
		precision = &p
	}
	if finite(m.Recall) {
		switch {
		case *m.Recall < 0 || *m.Recall > 1:
			recall = m.Recall // clamped by formatMetric
		case tp == 0 && *m.Recall > 0 && fn+ind+vulnerable > 0:
			// No true positive, yet recall claimed.
		case *m.Recall >= 1 && fn > 0:
			// Perfect recall beside false negatives.
		case *m.Recall == 0 && tp > 0:
			// Zero recall beside true positives.
		case tp+fn == 0 && vulnerable == 0:
			// Recall stated with no vulnerable case
			// it could be over: undefined, not a value.
		case tp+fn > 0 && *m.Recall > float64(tp)/float64(tp+fn)+1e-9:
			// Above TP/(TP+FN): no treatment scores a
			// denominator smaller than TP+FN, so this
			// recall contradicts its counts (lane N).
		case vulnerable > 0 && *m.Recall < float64(tp)/float64(vulnerable)-1e-9:
			// Below TP/vulnerable: no treatment scores
			// a denominator larger than all vulnerable
			// cases, so this recall is equally impossible.
		default:
			recall = m.Recall
		}
	}
	switch {
	case finite(m.F1) && (*m.F1 < 0 || *m.F1 > 1):
		f1 = m.F1 // clamped by formatMetric
	case precision != nil && *precision >= 0 && *precision <= 1 &&
		(recall != nil && *recall >= 0 && *recall <= 1 || *precision == 0):
		f := 0.0
		if recall != nil && *precision+*recall > 0 {
			f = 2 * *precision * *recall / (*precision + *recall)
		}
		// A stated F1 rounded to the printed 3 decimals
		// stays; a gross contradiction is replaced by
		// the derived figure.
		if finite(m.F1) && math.Abs(*m.F1-f) <= 1e-3 {
			f = *m.F1
		}
		f1 = &f
	}
	if finite(m.FlagsPerTP) {
		switch {
		case *m.FlagsPerTP < 0:
			flagsPerTP = m.FlagsPerTP // clamped
		case tp > 0 &&
			*m.FlagsPerTP >= float64(tp+fp)/float64(tp)-1e-9 &&
			*m.FlagsPerTP <= float64(tp+fp+ind)/float64(tp)+1e-9:
			flagsPerTP = m.FlagsPerTP
		}
	}
	// Wilson intervals must be the interval of a
	// denominator the counts allow (lane N
	// 2026-12-31): containing the point estimate is
	// not enough — TP=1/FP=1 carried a [0.490,0.510]
	// "95% CI". Precision's denominator is exactly
	// TP+FP; recall's lies between TP+FN and all
	// vulnerable cases under every treatment.
	precisionWilson := m.PrecisionWilson95
	if precision == nil || precisionWilson != nil &&
		(*precision < precisionWilson.Low-1e-9 || *precision > precisionWilson.High+1e-9) {
		precisionWilson = nil
	}
	if precisionWilson != nil {
		want := wilson95(tp, tp+fp)
		if want == nil || math.Abs(precisionWilson.Low-want.Low) > 1e-9 ||
			math.Abs(precisionWilson.High-want.High) > 1e-9 {
			precisionWilson = nil
		}
	}
	recallWilson := m.RecallWilson95
	if recall == nil || recallWilson != nil &&
		(*recall < recallWilson.Low-1e-9 || *recall > recallWilson.High+1e-9) {
		recallWilson = nil
	}
	if recallWilson != nil {
		plausible := false
		lo, hi := tp+fn, vulnerable
		if hi < lo {
			hi = lo
		}
		for den := lo; den <= hi; den++ {
			want := wilson95(tp, den)
			if want != nil && math.Abs(recallWilson.Low-want.Low) <= 1e-9 &&
				math.Abs(recallWilson.High-want.High) <= 1e-9 {
				plausible = true
				break
			}
		}
		if !plausible {
			recallWilson = nil
		}
	}
	return fmt.Sprintf("  %s: TP %d, FP %d, FN %d, TN %d, indeterminate %d, precision %s%s, recall %s%s, F1 %s, flags/TP %s\n",
		label, tp, fp, fn, tn, ind,
		formatMetric(precision, 0, 1),
		formatWilson(precisionWilson),
		formatMetric(recall, 0, 1), formatWilson(recallWilson),
		formatMetric(f1, 0, 1),
		formatMetric(flagsPerTP, 0, 1e19))
}

// formatMs / formatUs render timing figures without
// manufacturing a zero: a nonzero elapsed that rounds to
// "0.000" ms (or "0.00" us/case) prints "<0.001" (or
// "<0.01"), so a fast judge never reads as literally
// instantaneous. An exact zero still prints as zero.
func formatMs(v float64) string {
	text := fmt.Sprintf("%.3f", v)
	if v > 0 && text == "0.000" {
		return "<0.001"
	}
	return text
}

func formatUs(v float64) string {
	text := fmt.Sprintf("%.2f", v)
	if v > 0 && text == "0.00" {
		return "<0.01"
	}
	return text
}

// Text renders the report as the CLI prints it. Every
// line except the two timing lines is deterministic.
func (r Report) Text() string {
	var b strings.Builder
	b.WriteString("Verdict benchmark: similarity baseline vs deterministic oracle (offline, synthetic + recorded-shape cases)\n")
	b.WriteString("  baseline label: Autorize-equivalent similarity baseline (reimplementation — not Autorize, not Burp)\n")
	b.WriteString("  live-lab Autorize itself was NOT run (no Burp); these are not live crAPI/Juice Shop or field numbers\n")
	// A hand-built Report can carry impossible figures;
	// render the clamped shape Run would have produced.
	// Duplicate case rows count once (2026-12-29c):
	// Run refuses duplicate IDs, so a hand-built list
	// repeating one case must not inflate the corpus
	// or print the row twice.
	distinctCases := make([]CaseResult, 0, len(r.Cases))
	seenCase := map[string]bool{}
	for _, c := range r.Cases {
		key := foldConfusable(c.ID)
		if seenCase[key] {
			continue
		}
		seenCase[key] = true
		distinctCases = append(distinctCases, c)
	}
	if len(distinctCases) > MaxCases {
		// Run refuses a corpus over MaxCases; a
		// hand-built list longer than that renders
		// the capped shape, not an unbounded appendix.
		distinctCases = distinctCases[:MaxCases]
	}
	corpus := clampCount(r.CorpusSize)
	if corpus > MaxCases {
		// Lane N 2026-12-31: iterations already
		// clamped to MaxIterations, but corpus did
		// not clamp to MaxCases, so CorpusSize=MaxInt
		// printed verbatim and TP+FP bounded by it
		// overflowed negative in metricsLine.
		corpus = MaxCases
	}
	if corpus < len(distinctCases) {
		corpus = len(distinctCases)
	}
	if len(distinctCases) > 0 && corpus > len(distinctCases) {
		// Run always lists every case it scored; an
		// inflated CorpusSize beside a short case list
		// would shrink the per-case timing denominator
		// and manufacture a faster figure.
		corpus = len(distinctCases)
	}
	vulnerable := clampCount(r.VulnerableCount)
	if vulnerable > corpus {
		vulnerable = corpus
	}
	iterations := clampCount(r.Iterations)
	if iterations > MaxIterations {
		iterations = MaxIterations
	}
	simElapsed, oracleElapsed := clampElapsed(r.SimilarityElapsed), clampElapsed(r.OracleElapsed)
	fmt.Fprintf(&b, "  cases: %d (%d ground-truth vulnerable, %d not reportable BOLA)\n",
		corpus, vulnerable, corpus-vulnerable)
	b.WriteString("  corpus is adversarially weighted (public/reflected/cache shapes over-represented); corpus precision is not field precision\n")
	b.WriteString("  similarity primary counts \"Is enforced??\" as a triage flag (indeterminate overlaps TP/FP); oracle positive = reportable only (CONFIRMED twice)\n")
	b.WriteString(metricsLine("similarity baseline", r.Similarity, corpus, vulnerable))
	b.WriteString(metricsLine("deterministic oracle", r.Oracle, corpus, vulnerable))
	seenSensitivity := map[string]bool{}
	printedSensitivity := 0
	for _, row := range r.Sensitivity {
		if printedSensitivity >= 16 {
			break // lane N2: Run emits at most four rows
		}
		// Duplicate sensitivity rows print one line
		// (lane Y 2026-12-29b): Run emits one row per
		// treatment label.
		label := redactSecretLabel(row.Label)
		// Folded duplicate rows print once (2026-12-29d):
		// case/padding/separator spellings are one row.
		key := strings.Map(func(r rune) rune {
			if r == '-' || r == '_' || r == ' ' {
				return -1
			}
			return r
		}, strings.ToLower(strings.TrimSpace(foldConfusable(label))))
		if seenSensitivity[key] {
			continue
		}
		seenSensitivity[key] = true
		printedSensitivity++
		b.WriteString(metricsLine(label, row.Metrics, corpus, vulnerable))
	}
	perCase := func(elapsed time.Duration) float64 {
		if iterations <= 0 || corpus <= 0 {
			return 0
		}
		return float64(elapsed) / float64(time.Microsecond) /
			float64(iterations) / float64(corpus)
	}
	fmt.Fprintf(&b, "  timing (judging only, %d iterations, machine-local): similarity %s ms total, %s us/case; oracle %s ms total, %s us/case\n",
		iterations,
		formatMs(float64(simElapsed)/float64(time.Millisecond)), formatUs(perCase(simElapsed)),
		formatMs(float64(oracleElapsed)/float64(time.Millisecond)), formatUs(perCase(oracleElapsed)))
	b.WriteString("  per-case verdicts (GT = ground truth vulnerable):\n")
	cases := append([]CaseResult(nil), distinctCases...)
	sort.SliceStable(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
	for _, c := range cases {
		gt := "no"
		if c.Vulnerable {
			gt = "yes"
		}
		fmt.Fprintf(&b, "    %-28s GT %-3s similarity %-14s (sim %s)  oracle %s/%s reportable=%v\n",
			redactSecretLabel(c.ID), gt, redactSecretLabel(string(c.Similarity.Verdict)),
			formatSimilarity(c.Similarity.Similarity),
			redactSecretLabel(string(c.OracleVerdict)), redactSecretLabel(c.OracleRule),
			c.OracleReportable)
	}
	b.WriteString("  note: second clean run re-judges the same recorded cross response (determinism model, not a live re-request); oracle timing therefore covers two judgements per case (plus a fresh-session replay where present) against one similarity judgement, so the per-case figures are not like-for-like unit costs; network and rate-limiter costs are not measured here.\n")
	return b.String()
}
