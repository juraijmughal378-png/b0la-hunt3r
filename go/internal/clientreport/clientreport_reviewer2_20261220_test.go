package clientreport

// Reviewer second pass, 2026-12-20 (wave27 BS): hand-built
// Report rendering, duplicate scope union, scrub shapes
// that survived the first pass, stored-field sanitisation,
// class derivation edges and ML claim synonyms. Every
// secret below is a fake fixture assembled at runtime.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

func TestReviewer2HandBuiltReportCannotLeakOrMiscount(t *testing.T) {
	marker := "b0la-canary-" + strings.Repeat("0123456789abcdef", 2)
	p := bolaPack()
	p.Canary.MarkerSHA256 = marker + "`\n# injected"
	p.Exchanges[0].ResponseSHA256 = marker + "|x"
	// Stale/hand-built aggregates must not contradict the
	// findings actually rendered.
	r := Report{
		Title: "Hand built",
		Findings: []Finding{{Pack: p,
			Class: "object_read|evil\n# injected"}},
		BySeverity: map[string]int{"critical": 9},
		ByClass:    map[string]int{"bogus|class": 7},
	}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		if strings.Contains(out, marker) || strings.Contains(out, "\n# injected") {
			t.Errorf("%s leaked hand-built hash/class injection:\n%s", name, out)
		}
		if !strings.Contains(out, "Highest confirmed severity: high (1 of 1") {
			t.Errorf("%s executive severity contradicts findings:\n%s", name, out)
		}
		if strings.Contains(out, "| critical | 9 |") ||
			strings.Contains(out, "<th scope=\"row\">critical</th><td class=\"num\">9</td>") {
			t.Errorf("%s severity table used stale aggregates:\n%s", name, out)
		}
	}
	md := Markdown(r)
	if !strings.Contains(md, "| high | 1 |") || strings.Contains(md, "bogus|class") {
		t.Errorf("markdown tables not derived from findings:\n%s", md)
	}
}

func TestReviewer2DuplicateScopeUnion(t *testing.T) {
	base := bolaPack()
	dup := bolaPack()
	dup.Safety.ScopeHosts = []string{"127.0.0.1:8888", "second.example.com"}
	dup.Safety.Methods = []string{"GET", "DELETE"}
	dup.Safety.WritesExcluded = false
	r, err := Build(Input{Packs: []proofcontract.Pack{base, dup}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.Duplicates != 1 {
		t.Fatalf("findings=%d dup=%d", len(r.Findings), r.Duplicates)
	}
	// The duplicate copy is evidence about the same finding:
	// its scope/write facts must not vanish, or the report
	// understates what was exercised.
	if !r.WritesUsed {
		t.Errorf("WritesUsed=false, duplicate copy used writes")
	}
	joined := strings.Join(r.Hosts, ",") + ";" + strings.Join(r.Methods, ",")
	if !strings.Contains(joined, "second.example.com") || !strings.Contains(joined, "DELETE") {
		t.Errorf("scope union lost duplicate facts: %s", joined)
	}
}

func TestReviewer2ScrubShapes(t *testing.T) {
	basicLetters := "dXNl" + "cjpw" + "YXNz" // fake user:pass, letters only
	pemBody := strings.Repeat("ZmFrZWtleW1hdGVyaWFs", 3)
	secrets := []string{
		"Authorization Basic " + basicLetters,
		"bearer abc123",
		"-----BEGIN " + "PRIVATE KEY-----\n" + pemBody + "\n-----END " + "PRIVATE KEY-----",
		"-----BEGIN RSA " + "PRIVATE KEY-----\n" + pemBody,
	}
	for _, s := range secrets {
		got := scrub(s)
		for _, leak := range []string{basicLetters, "abc123", pemBody} {
			if strings.Contains(got, leak) {
				t.Errorf("scrub leaked %q from %q -> %q", leak, s, got)
			}
		}
	}
	prose := []string{
		"basic authentication is not used",
		"the bearer bonds were reviewed",
	}
	for _, s := range prose {
		if got := scrub(s); got != s {
			t.Errorf("prose mangled: %q -> %q", s, got)
		}
	}
}

func TestReviewer2BuildSanitisesStoredFieldsAndCopiesML(t *testing.T) {
	secret := "hunter" + "2secretvalue"
	ece := 0.00201
	ml := &MLRankingSummary{
		Model: "ranker", Candidates: 100,
		RankedTestsToFirst: 2, UnrankedBaseline: 10,
		AUC: 0.9, PrecisionAtK: 0.8, PrecisionK: 10,
		DataLabel:         "synthetic holdout",
		CalibrationMethod: "temperature scaling", CalibrationECE: &ece,
	}
	r, err := Build(Input{
		Title: "Report token=" + secret, Client: "Acme token=" + secret,
		Packs: []proofcontract.Pack{bolaPack()},
		Matrix: []matrixreport.Row{{Name: "check", Method: "GET",
			Verdict: "INCONCLUSIVE", CleanupVerified: true,
			Detail: "token=" + secret}},
		MLRanking: ml,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.Title+r.Client+r.Matrix[0].Detail, secret) {
		t.Errorf("stored report fields carry raw secret: %q %q %q",
			r.Title, r.Client, r.Matrix[0].Detail)
	}
	// Mutating the caller's summary after Build must not
	// rewrite the already-built report.
	ml.AUC = 0.1
	*ml.CalibrationECE = 0.9
	if r.MLRanking.AUC != 0.9 || *r.MLRanking.CalibrationECE != 0.00201 {
		t.Errorf("report aliases caller ML summary: auc=%v ece=%v",
			r.MLRanking.AUC, *r.MLRanking.CalibrationECE)
	}
}

func TestReviewer2ClassDerivationEdges(t *testing.T) {
	p := bolaPack()
	p.Finding.Title = "Privileged endpoint reachable by bob"
	p.Finding.OWASP = "API5:2023 Broken Function Level Authorization"
	if got := deriveClass(p); got != "function_level" {
		t.Errorf("OWASP with suffix: class=%q, want function_level", got)
	}
	p.Finding.Title = "Deleted alice's private object as bob"
	p.Finding.OWASP = "API1:2023"
	if got := deriveClass(p); got != "object_delete" {
		t.Errorf("leading-verb title: class=%q, want object_delete", got)
	}
}

func TestReviewer2MLClaimAndLabelEdges(t *testing.T) {
	base := MLRankingSummary{
		Candidates: 100, RankedTestsToFirst: 2, UnrankedBaseline: 10,
		AUC: 0.9, PrecisionAtK: 0.8, PrecisionK: 10,
		DataLabel: "synthetic holdout",
	}
	for _, notes := range []string{
		"the model verified this vulnerability",
		"ML confirmation of the finding",
	} {
		s := base
		s.Notes = notes
		if err := s.Validate(); err == nil {
			t.Errorf("notes %q accepted, want ML-claim rejection", notes)
		}
	}
	s := base
	s.DataLabel = "production data, isn't synthetic"
	if err := s.Validate(); err == nil {
		t.Errorf("negated synthetic label accepted")
	}
	// Legitimate ML prose must survive: validating the
	// model on synthetic data is not a finding claim.
	s = base
	s.Notes = "model validated on the synthetic holdout"
	if err := s.Validate(); err != nil {
		t.Errorf("legitimate notes rejected: %v", err)
	}
}

func TestReviewer2MarkdownEmphasisAndStructure(t *testing.T) {
	p := bolaPack()
	p.Finding.Title = "**CONFIRMED** ~~safe~~ __bold__"
	p.Identities.Owner = "alice*admin"
	p.Exchanges[0].Identity = "alice*admin"
	r, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err != nil {
		t.Fatal(err)
	}
	md := Markdown(r)
	if strings.Contains(md, "**CONFIRMED**") || strings.Contains(md, "~~safe~~") ||
		strings.Contains(md, "__bold__") {
		t.Errorf("operator emphasis rendered as markup:\n%s", md)
	}
	if got := inline("1. fake step"); !strings.HasPrefix(got, "\\") {
		t.Errorf("ordered-list structure not escaped: %q", got)
	}
	if got := inline("---"); !strings.HasPrefix(got, "\\") {
		t.Errorf("thematic-break structure not escaped: %q", got)
	}
	// HTML retest steps must show the identity literally,
	// without Markdown escape backslashes.
	if html := HTML(r); strings.Contains(html, `alice\*admin`) ||
		!strings.Contains(html, "alice*admin") {
		t.Errorf("html retest identity mangled:\n%s", html)
	}
}
