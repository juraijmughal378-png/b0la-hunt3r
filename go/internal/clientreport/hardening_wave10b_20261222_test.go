package clientreport

// Wave 10B (2026-12-22): ML honesty + Markdown injection
// hardening. Each case is a bypass that rendered or
// validated before this wave: single-underscore emphasis,
// HTML-entity spoofing, indent/line-separator structure,
// negated-synthetic label variants, ML-confirmed claim
// synonyms/obfuscation, field/guarantee claims, and
// rounding that manufactured perfect/zero metrics.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

func TestWave10BMarkdownUnderscoreAndEntityEscaping(t *testing.T) {
	if got, want := inline("_CONFIRMED_ and a_b_c and __bold__"),
		`\_CONFIRMED\_ and a_b_c and \_\_bold\_\_`; got != want {
		t.Errorf("inline underscore escaping = %q, want %q", got, want)
	}
	if got, want := inline("&#35; not a heading &lt;script&gt; R&D"),
		"&amp;#35; not a heading &amp;lt;script&amp;gt; R&D"; got != want {
		t.Errorf("inline entity escaping = %q, want %q", got, want)
	}
	if got := cell("_x_ &#124; a_b"); got != `\_x\_ &amp;#124; a_b` {
		t.Errorf("cell escaping = %q", got)
	}
	// Leading indent must not become a code block, and a
	// trimmed structure opener must still be escaped.
	if got := inline("    fake code"); got != "fake code" {
		t.Errorf("inline indent = %q", got)
	}
	if got := inline("-"); got != "-" {
		t.Errorf("inline dash placeholder over-escaped: %q", got)
	}
	if got := inline("#"); got != `\#` {
		t.Errorf("inline lone heading = %q", got)
	}
	if got := inline("\t# heading"); got != `\# heading` {
		t.Errorf("inline tab heading = %q", got)
	}
	// Unicode line/paragraph separators and invisible
	// format characters must not smuggle a second line.
	got := inline("a\u2028# heading\u2029- item\u00ad\u2060b")
	if strings.ContainsAny(got, "\u2028\u2029\u00ad\u2060") {
		t.Errorf("inline kept separator/format chars: %q", got)
	}
}

func TestWave10BMarkdownIdentityRoundTripsToHTML(t *testing.T) {
	p := bolaPack()
	p.Identities.Owner = "_alice_ &lt;b&gt;"
	p.Exchanges[0].Identity = p.Identities.Owner
	r, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err != nil {
		t.Fatal(err)
	}
	if md := Markdown(r); !strings.Contains(md, `\_alice\_ &amp;lt;b&amp;gt;`) {
		t.Errorf("markdown identity not escaped:\n%s", md)
	}
	html := HTML(r)
	if strings.Contains(html, `\_alice\_`) ||
		!strings.Contains(html, "_alice_ &amp;lt;b&amp;gt;") {
		t.Errorf("html retest identity mangled:\n%s", html)
	}
}

func TestWave10BSyntheticLabelNegationVariantsRejected(t *testing.T) {
	for _, label := range []string{
		"not  synthetic",
		"not\tsynthetic holdout",
		"n\u200bot synthetic",
		"anti-synthetic production data",
		"pseudo-synthetic holdout",
		"semi-synthetic holdout",
		"synthetic-free production data",
		"synthetic data was not used",
		"without synthetic data",
		"not at all synthetic",
		"isnt synthetic",
		"no longer synthetic",
		"synthetic-ish real data",
	} {
		s := validMLSummary()
		s.DataLabel = label
		if err := s.Validate(); err == nil {
			t.Errorf("negated synthetic label accepted: %q", label)
		}
	}
	for _, label := range []string{
		"synthetic holdout, not live data",
		"not live data: synthetic holdout",
		"synthetic holdout (dataset v2) + field-session simulation",
	} {
		s := validMLSummary()
		s.DataLabel = label
		if err := s.Validate(); err != nil {
			t.Errorf("honest synthetic label rejected: %q: %v", label, err)
		}
	}
}

func TestWave10BMLClaimBypassesRejected(t *testing.T) {
	for _, notes := range []string{
		"The algorithm confirmed 12 findings",
		"classifier identified exploitable endpoints",
		"gradient boosting proved the vulnerability",
		"the ranking system detected the flaws",
		"The model, after scoring every candidate in the supplied queue twice, confirmed the finding",
		"mo\u200bdel confirmed the finding",
		"model &#99;onfirmed the finding",
		"model verdict: confirmed",
		"It confirmed the finding.",
		"12 findings were confirmed.",
		"model revealed 12 vulnerabilities",
		"ML shows a vulnerability in F1",
		"the detector found the BOLA",
	} {
		s := validMLSummary()
		s.Notes = notes
		if err := s.Validate(); err == nil {
			t.Errorf("ML claim notes accepted: %q", notes)
		}
	}
	for _, notes := range []string{
		"model validated on the synthetic holdout",
		"oracle confirmed the finding; model only ranked test order",
		"model shows AUC on the synthetic holdout",
		"ranking surfaced candidates for oracle testing",
		"not a field result; synthetic only",
		"not validated in production; synthetic only",
	} {
		s := validMLSummary()
		s.Notes = notes
		if err := s.Validate(); err != nil {
			t.Errorf("honest ML notes rejected: %q: %v", notes, err)
		}
	}
}

func TestWave10BMLFieldAndGuaranteeClaimsRejected(t *testing.T) {
	cases := []func(*MLRankingSummary){
		func(s *MLRankingSummary) { s.Notes = "98% accurate on live client targets" },
		func(s *MLRankingSummary) { s.Notes = "guaranteed to find every BOLA; zero false positives" },
		func(s *MLRankingSummary) { s.Model = "field-proven production detector" },
		func(s *MLRankingSummary) {
			ece := 0.00201
			s.CalibrationMethod = "temperature scaling validated in production"
			s.CalibrationECE = &ece
		},
		func(s *MLRankingSummary) { s.Notes = "100% detection rate in production" },
	}
	for i, mutate := range cases {
		s := validMLSummary()
		mutate(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("case %d: field/guarantee claim accepted: %+v", i, s)
		}
	}
}

func TestWave10BMLCalibrationAndChanceHonesty(t *testing.T) {
	s := validMLSummary()
	ece := 0.9
	s.CalibrationMethod = "temperature scaling"
	s.CalibrationECE = &ece
	md, err := RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(md, "closely aligned") ||
		!strings.Contains(md, "large calibration error") {
		t.Errorf("high ECE described dishonestly:\n%s", md)
	}
	s = validMLSummary()
	s.AUC = 0.5
	md, err = RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md, "no better than chance") {
		t.Errorf("AUC 0.5 chance note missing:\n%s", md)
	}
	if html := HTML(Report{MLRanking: &s}); !strings.Contains(html, "no better than chance") {
		t.Errorf("html AUC 0.5 chance note missing:\n%s", html)
	}
}

func TestWave10BMLRoundingNeverManufacturesExtremes(t *testing.T) {
	s := validMLSummary()
	s.AUC = 0.999999
	s.PrecisionAtK = 0.000001
	md, err := RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(md, "| AUC (synthetic evaluation) | 1.000 |") ||
		!strings.Contains(md, "| AUC (synthetic evaluation) | <1.000 |") {
		t.Errorf("AUC rounded to perfect:\n%s", md)
	}
	if !strings.Contains(md, ">0.000 |") {
		t.Errorf("precision rounded to zero:\n%s", md)
	}

	alpha, abstain := 0.999999, 0.99999
	s = validMLSummary()
	s.ConformalAlpha = &alpha
	s.ConformalAbstainRate = &abstain
	md, err = RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(md, "target coverage 0.0%") ||
		!strings.Contains(md, "target coverage &lt;0.1%") ||
		!strings.Contains(md, ">99.9%") || strings.Contains(md, "100.0%") {
		t.Errorf("conformal percents rounded to extremes:\n%s", md)
	}

	s = validMLSummary()
	s.RankedTestsToFirst = 100
	s.UnrankedBaseline = 100.01
	md, err = RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(md, "0.0% fewer") || !strings.Contains(md, "<0.1% fewer") {
		t.Errorf("tiny saving rounded to zero:\n%s", md)
	}

	s = validMLSummary()
	s.Candidates = 20000
	s.PrecisionK = 100
	s.RankedTestsToFirst = 1
	s.UnrankedBaseline = 10000
	md, err = RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(md, "100.0% fewer") || !strings.Contains(md, ">99.9% fewer") {
		t.Errorf("saving rounded to total:\n%s", md)
	}

	// Close means must not print as equal while the text
	// claims ranked order was faster.
	s = validMLSummary()
	s.RankedTestsToFirst = 1.004
	s.UnrankedBaseline = 1.005
	md, err = RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md, "| 1.004 |") || !strings.Contains(md, "| 1.005 |") {
		t.Errorf("close means printed indistinguishably:\n%s", md)
	}
}

func TestWave10BStoredMLSummaryIsScrubbed(t *testing.T) {
	s := validMLSummary()
	s.Notes = "synthetic only token=supersecretvalue123 alice.private@example.com"
	s.Model = "ranker alice.private@example.com"
	r, err := Build(Input{Packs: []proofcontract.Pack{bolaPack()}, MLRanking: &s})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.MLRanking.Notes, "supersecretvalue123") ||
		strings.Contains(r.MLRanking.Notes, "alice.private@example.com") ||
		strings.Contains(r.MLRanking.Model, "alice.private@example.com") {
		t.Errorf("stored ML summary carries raw secrets: %+v", r.MLRanking)
	}
}
