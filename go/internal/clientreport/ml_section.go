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
}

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
		`|\b(ml|ai|model)[ -](confirmed|detected|identified|proved|found)\b`)

var syntheticLabelRe = regexp.MustCompile(`(?i)(^|[^a-z])synthetic\b`)
var syntheticNegationRe = regexp.MustCompile(`(?i)\b(not|no|non)[ -]?synthetic\b|\bnonsynthetic\b`)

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
		"model":      {s.Model, 120},
		"data label": {s.DataLabel, 160},
		"notes":      {s.Notes, 500},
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
	fmt.Fprintf(&b, "| Candidates ranked | %d |\n", s.Candidates)
	fmt.Fprintf(&b, "| Mean tests to first oracle-confirmed candidate (ranked order) | %.2f |\n",
		s.RankedTestsToFirst)
	fmt.Fprintf(&b, "| Mean tests to first oracle-confirmed candidate (unranked baseline) | %.2f |\n",
		s.UnrankedBaseline)
	fmt.Fprintf(&b, "| AUC (synthetic evaluation) | %.3f |\n", s.AUC)
	fmt.Fprintf(&b, "| Precision@%d (synthetic evaluation) | %.3f |\n\n", s.PrecisionK, s.PrecisionAtK)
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
	if strings.TrimSpace(s.Notes) != "" {
		fmt.Fprintf(&b, "Notes: %s\n\n", inline(s.Notes))
	}
	return b.String(), nil
}
