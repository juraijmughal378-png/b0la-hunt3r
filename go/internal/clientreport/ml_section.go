package clientreport

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode/utf8"
)

// MLRankingSummary is the optional candidate-ranking
// summary a client report may carry alongside its
// findings. It describes test ORDER only: the model
// ranks which candidates to exercise first, every
// candidate is still tested, and only the deterministic
// oracle (canary/private-value proof, controls clean,
// second clean run) confirms a finding. Nothing in this
// summary is a finding, and rendering it can never add
// to, clear, or filter the confirmed count.
//
// The metrics this project can honestly report today are
// synthetic (see docs/ml-ranking.md), so the data label
// is mandatory and must say so: a summary without an
// explicit synthetic-data label is rejected rather than
// rendered with the caveat quietly dropped.
type MLRankingSummary struct {
	// Model names the ranker (optional, scrubbed).
	Model string
	// Candidates is the number of candidate checks the
	// ranking ordered.
	Candidates int
	// RankedTestsToFirst is the mean number of tests to
	// the first oracle-confirmed candidate when tests run
	// in ranked order.
	RankedTestsToFirst float64
	// UnrankedBaseline is the same mean under the
	// unranked (e.g. random/discovery) order.
	UnrankedBaseline float64
	// AUC is the ranking AUC on the labelled evaluation.
	AUC float64
	// PrecisionAtK is precision at PrecisionK.
	PrecisionAtK float64
	PrecisionK   int
	// DataLabel is mandatory and must identify the data
	// as synthetic, e.g. "synthetic holdout (dataset v2)".
	DataLabel string
	// Notes is optional operator context (scrubbed and
	// Markdown-escaped on render). Notes claiming the ML
	// layer confirmed a finding are rejected.
	Notes string
	// CalibrationMethod / CalibrationECE are the optional
	// score-calibration result on the same synthetic
	// evaluation (e.g. "temperature scaling", ECE
	// 0.00201). They must be supplied together: a method
	// without its error, or an error without its method,
	// is an incomplete claim and is rejected.
	CalibrationMethod string
	CalibrationECE    *float64
	// ConformalAlpha is the optional split-conformal
	// error rate (target coverage 1-alpha) for the
	// abstention rule that defers ambiguous candidates.
	// ConformalAbstainRate is the optional fraction of
	// candidates deferred at that alpha; it is meaningless
	// without the alpha, so supplying it alone is rejected.
	// Neither number ever clears a candidate: deferred
	// candidates are still tested, just later / by hand.
	ConformalAlpha       *float64
	ConformalAbstainRate *float64
}

// V5 synthetic-evaluation calibration numbers
// (2026-12-20). Synthetic, like every metric this layer
// can honestly report today: an upper bound from a
// synthetic holdout, never a field result, and never a
// claim about any client's target. Operators quoting the
// v5 run should use these constants (with a synthetic
// DataLabel) instead of retyping the numbers.
const (
	V5SyntheticAUC      = 0.97462
	V5CalibrationMethod = "temperature scaling"
	V5TemperatureECE    = 0.00201
)

// mlConfirmedClaimRe catches free text that credits the
// model with a confirmation, in either direction
// ("ML confirmed ...", "... confirmed by the model").
// The disclaimer in the rendered section is fixed text;
// operator text must not contradict it.
// Verb set widened 2026-12-20 (second review): the
// confirm-only guard was synonym-bypassable ("model
// identified/detected/proved/found/flagged ...").
var mlConfirmedClaimRe = regexp.MustCompile(
	`(?i)\b(ml|ai|model|machine[ -]learning|ranker)\b[^.\n]{0,40}\b(confirm(ed|s|ing)?|detect(ed|s|ing)?|identif(y|ied|ies|ying)|prov(e|ed|es|ing)|found|finds|flag(ged|s|ging)?|discover(ed|s|ing)?)\b` +
		`|\b(confirm(ed|s|ing)?|detect(ed|s|ing)?|identif(y|ied|ies|ying)|prov(e|ed|es|ing))\b[^.\n]{0,40}\bby\s+(the\s+|our\s+)?(ml|ai|model|machine[ -]learning|ranker)\b` +
		`|\b(ml|ai|model)[ -](confirmed|detected|identified|proved|found)\b` +
		// Second pass: verify/validate/establish only
		// count as a claim with a finding-shaped object,
		// so "model validated on the synthetic holdout"
		// stays legitimate; plus the noun form.
		`|\b(ml|ai|model|machine[ -]learning|ranker)\b[^.\n]{0,40}\b(verif(y|ied|ies|ying)|validat(e|ed|es|ing)|establish(ed|es|ing)?)\b[^.\n]{0,40}\b(finding|vulnerabilit|issue|bug|bola|bfla)` +
		`|\b(ml|ai|model|machine[ -]learning|ranker)\b[^.\n]{0,20}\bconfirmation\b`)

var syntheticLabelRe = regexp.MustCompile(`(?i)(^|[^a-z])synthetic\b`)
var syntheticNegationRe = regexp.MustCompile(`(?i)\b(not|no|non|never)[ -]?synthetic\b|\bnonsynthetic\b|n't\s+synthetic\b`)

// Validate enforces the summary's honesty invariants:
// finite, in-range metrics, a mandatory synthetic-data
// label, bounded free text, and no ML-confirmed claim.
func (s MLRankingSummary) Validate() error {
	if s.Candidates <= 0 {
		return fmt.Errorf("ml ranking summary: candidates must be positive, got %d", s.Candidates)
	}
	if s.Candidates > 100_000_000 {
		return fmt.Errorf("ml ranking summary: candidates %d exceeds sanity cap", s.Candidates)
	}
	for name, v := range map[string]float64{
		"ranked tests-to-first": s.RankedTestsToFirst,
		"unranked baseline":     s.UnrankedBaseline,
		"AUC":                   s.AUC,
		"precision@k":           s.PrecisionAtK,
	} {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("ml ranking summary: %s must be finite", name)
		}
	}
	if s.RankedTestsToFirst < 1 || s.RankedTestsToFirst > float64(s.Candidates) {
		return fmt.Errorf("ml ranking summary: ranked tests-to-first %.4g outside (0, candidates=%d]",
			s.RankedTestsToFirst, s.Candidates)
	}
	if s.UnrankedBaseline < 1 || s.UnrankedBaseline > float64(s.Candidates) {
		return fmt.Errorf("ml ranking summary: unranked baseline %.4g outside (0, candidates=%d]",
			s.UnrankedBaseline, s.Candidates)
	}
	if s.AUC < 0 || s.AUC > 1 {
		return fmt.Errorf("ml ranking summary: AUC %.4g outside [0, 1]", s.AUC)
	}
	if s.PrecisionAtK < 0 || s.PrecisionAtK > 1 {
		return fmt.Errorf("ml ranking summary: precision@k %.4g outside [0, 1]", s.PrecisionAtK)
	}
	if s.PrecisionK <= 0 || s.PrecisionK > s.Candidates {
		return fmt.Errorf("ml ranking summary: precision k=%d outside (0, candidates=%d]",
			s.PrecisionK, s.Candidates)
	}
	if err := s.validateCalibration(); err != nil {
		return err
	}
	label := strings.TrimSpace(s.DataLabel)
	if label == "" {
		return fmt.Errorf("ml ranking summary: synthetic-data label is mandatory")
	}
	if syntheticNegationRe.MatchString(label) || !syntheticLabelRe.MatchString(label) {
		return fmt.Errorf("ml ranking summary: data label %q must identify the data as synthetic",
			scrub(label))
	}
	for name, text := range map[string]struct {
		value string
		max   int
	}{
		"model":              {s.Model, 120},
		"calibration method": {s.CalibrationMethod, 80},
		"data label":         {s.DataLabel, 160},
		"notes":              {s.Notes, 500},
	} {
		if utf8.RuneCountInString(text.value) > text.max {
			return fmt.Errorf("ml ranking summary: %s exceeds %d characters", name, text.max)
		}
		if mlConfirmedClaimRe.MatchString(text.value) {
			return fmt.Errorf("ml ranking summary: %s claims ML confirmed a finding; "+
				"the model ranks test order only and the deterministic oracle confirms", name)
		}
	}
	return nil
}

// validateCalibration enforces the optional calibration /
// conformal invariants: supplied together or not at all,
// finite and in range.
func (s MLRankingSummary) validateCalibration() error {
	method := strings.TrimSpace(s.CalibrationMethod)
	if (method == "") != (s.CalibrationECE == nil) {
		return fmt.Errorf("ml ranking summary: calibration method and ECE " +
			"must be supplied together")
	}
	if s.CalibrationECE != nil {
		if math.IsNaN(*s.CalibrationECE) || math.IsInf(*s.CalibrationECE, 0) {
			return fmt.Errorf("ml ranking summary: calibration ECE must be finite")
		}
		if *s.CalibrationECE < 0 || *s.CalibrationECE > 1 {
			return fmt.Errorf("ml ranking summary: calibration ECE %.4g outside [0, 1]",
				*s.CalibrationECE)
		}
	}
	if s.ConformalAbstainRate != nil && s.ConformalAlpha == nil {
		return fmt.Errorf("ml ranking summary: conformal abstain rate " +
			"requires the conformal alpha it was measured at")
	}
	if s.ConformalAlpha != nil {
		if math.IsNaN(*s.ConformalAlpha) || math.IsInf(*s.ConformalAlpha, 0) {
			return fmt.Errorf("ml ranking summary: conformal alpha must be finite")
		}
		if *s.ConformalAlpha <= 0 || *s.ConformalAlpha >= 1 {
			return fmt.Errorf("ml ranking summary: conformal alpha %.4g outside (0, 1)",
				*s.ConformalAlpha)
		}
	}
	if s.ConformalAbstainRate != nil {
		if math.IsNaN(*s.ConformalAbstainRate) || math.IsInf(*s.ConformalAbstainRate, 0) {
			return fmt.Errorf("ml ranking summary: conformal abstain rate must be finite")
		}
		if *s.ConformalAbstainRate < 0 || *s.ConformalAbstainRate > 1 {
			return fmt.Errorf("ml ranking summary: conformal abstain rate %.4g outside [0, 1]",
				*s.ConformalAbstainRate)
		}
	}
	return nil
}

// formatMetric renders a [0,1] metric at up to five
// decimal places, keeping at least three: 0.976 stays
// "0.976" and the v5 AUC 0.97462 is not rounded away to
// "0.975" by a fixed %.3f.
func formatMetric(v float64) string {
	s := fmt.Sprintf("%.5f", v)
	s = strings.TrimRight(s, "0")
	for len(s)-strings.Index(s, ".")-1 < 3 {
		s += "0"
	}
	return s
}

// mlMetricRows is the shared metric table (label, value)
// for the Markdown and HTML sections, so both formats
// quote identical numbers.
func (s MLRankingSummary) mlMetricRows() [][2]string {
	rows := [][2]string{
		{"Candidates ranked", fmt.Sprintf("%d", s.Candidates)},
		{"Mean tests to first oracle-confirmed candidate (ranked order)",
			fmt.Sprintf("%.2f", s.RankedTestsToFirst)},
		{"Mean tests to first oracle-confirmed candidate (unranked baseline)",
			fmt.Sprintf("%.2f", s.UnrankedBaseline)},
		{"AUC (synthetic evaluation)", formatMetric(s.AUC)},
		{fmt.Sprintf("Precision@%d (synthetic evaluation)", s.PrecisionK),
			formatMetric(s.PrecisionAtK)},
	}
	if s.CalibrationECE != nil {
		rows = append(rows, [2]string{
			fmt.Sprintf("Calibration ECE after %s (synthetic evaluation)",
				strings.TrimSpace(s.CalibrationMethod)),
			formatMetric(*s.CalibrationECE),
		})
	}
	if s.ConformalAlpha != nil {
		rows = append(rows, [2]string{
			"Conformal abstention alpha (synthetic evaluation)",
			formatMetric(*s.ConformalAlpha),
		})
	}
	if s.ConformalAbstainRate != nil {
		rows = append(rows, [2]string{
			"Conformal abstention rate at that alpha (synthetic evaluation)",
			fmt.Sprintf("%.1f%%", *s.ConformalAbstainRate*100),
		})
	}
	return rows
}

// mlCalibrationLines explains, in plain text shared by
// both renderers, what the calibration / conformal
// numbers do and do not mean. Empty when neither was
// supplied. The method name is operator text; renderers
// escape the whole line.
func (s MLRankingSummary) mlCalibrationLines() []string {
	var lines []string
	if s.CalibrationECE != nil {
		lines = append(lines, fmt.Sprintf(
			"Calibration: after %s, expected calibration error (ECE) was %s on the "+
				"synthetic evaluation — scores there were closely aligned with "+
				"observed frequencies. That does not make a score a probability on "+
				"a live target: distribution shift breaks calibration, so re-calibrate "+
				"on real labelled data before relying on score values. Ordering, not "+
				"the score value, is what this report uses.",
			strings.TrimSpace(s.CalibrationMethod), formatMetric(*s.CalibrationECE)))
	}
	if s.ConformalAlpha != nil {
		line := fmt.Sprintf(
			"Conformal abstention: at alpha %s (target coverage %.1f%% on the "+
				"synthetic evaluation), ambiguous candidates are deferred rather "+
				"than auto-cleared — deferred candidates are still tested. The "+
				"coverage guarantee assumes exchangeability with the calibration "+
				"data; drift breaks it.",
			formatMetric(*s.ConformalAlpha), (1-*s.ConformalAlpha)*100)
		if s.ConformalAbstainRate != nil {
			line += fmt.Sprintf(" %.1f%% of synthetic candidates were deferred "+
				"at that alpha.", *s.ConformalAbstainRate*100)
		}
		lines = append(lines, line)
	}
	return lines
}

// RenderMLRankingSection renders the optional ML ranking
// Markdown section. A nil summary renders as the empty
// string (the section is omitted); an invalid summary is
// an error, never a silently weakened section. All
// operator text passes through the same scrubbing and
// Markdown escaping as the rest of the report.
//
// The section states on its face that the model ranks
// test order only, did not confirm any finding, and that
// the metrics are synthetic — an upper bound from a
// synthetic evaluation, not a field result.
func RenderMLRankingSection(s *MLRankingSummary) (string, error) {
	if s == nil {
		return "", nil
	}
	if err := s.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("## Candidate ranking (ML, test-order only)\n\n")
	b.WriteString("The ML model ranks test order only: it decides which candidates are " +
		"exercised first, every candidate is still tested, and it does not confirm, " +
		"clear or filter findings. **The model did not confirm any finding in this " +
		"report** — confirmation comes only from the deterministic oracle (canary / " +
		"private-value proof under a second identity, controls clean, second clean run).\n\n")
	if strings.TrimSpace(s.Model) != "" {
		fmt.Fprintf(&b, "- Model: %s\n", inline(s.Model))
	}
	fmt.Fprintf(&b, "- Data: %s (synthetic evaluation — an upper bound, not a field result or live proof)\n",
		inline(s.DataLabel))
	b.WriteString("\n| Metric | Value |\n|---|---:|\n")
	for _, row := range s.mlMetricRows() {
		fmt.Fprintf(&b, "| %s | %s |\n", inline(row[0]), row[1])
	}
	b.WriteString("\n")
	if s.RankedTestsToFirst < s.UnrankedBaseline {
		saving := (1 - s.RankedTestsToFirst/s.UnrankedBaseline) * 100
		fmt.Fprintf(&b, "In this synthetic evaluation, ranked order reached the first "+
			"oracle-confirmed candidate after %.1f%% fewer tests than the unranked "+
			"baseline. That is a test-ordering result on synthetic data, not evidence "+
			"about this target.\n\n", saving)
	} else {
		b.WriteString("In this synthetic evaluation, ranked order did not beat the " +
			"unranked baseline; no time saving is claimed.\n\n")
	}
	if s.AUC < 0.5 {
		b.WriteString("Note: AUC below 0.5 is worse than chance on this evaluation; " +
			"the ranking should not be relied on for ordering.\n\n")
	}
	for _, line := range s.mlCalibrationLines() {
		fmt.Fprintf(&b, "%s\n\n", inline(line))
	}
	if strings.TrimSpace(s.Notes) != "" {
		fmt.Fprintf(&b, "Notes: %s\n\n", inline(s.Notes))
	}
	return b.String(), nil
}
