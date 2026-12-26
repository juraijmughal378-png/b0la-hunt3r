package clientreport

import (
	"math"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Review 2026-12-26 (Week 4 Oracle): client-report honesty
// + fix-recommendation quality. The executive summary
// claims every finding was proven cross-identity and
// reproduced on a second clean run; a hand-built Report
// (or a hand-edited pack that reached Build) must not be
// able to render that claim over a pack whose own record
// refutes it, cleanup state must be flagged on the
// finding itself, and the fix layer must be class-true,
// priority-ordered and honest about missing/generic pack
// remediation.

func TestReview20261226ConfirmationBarDemotes(t *testing.T) {
	variants := []struct {
		name   string
		mutate func(f *Finding)
	}{
		{"single run", func(f *Finding) { f.Pack.Reproduction.Runs = 1 }},
		{"second run not confirmed", func(f *Finding) {
			f.Pack.Reproduction.SecondRunConfirmed = false
		}},
		{"same identity fullwidth", func(f *Finding) {
			f.Pack.Identities.AccessedAs = "ａｌｉｃｅ"
		}},
		{"same identity case and padding", func(f *Finding) {
			f.Pack.Identities.AccessedAs = " Alice "
		}},
		{"empty accessed identity", func(f *Finding) {
			f.Pack.Identities.AccessedAs = "  "
		}},
		{"cache leak class", func(f *Finding) { f.Class = "cache_leak" }},
		{"disguised field-stripped class", func(f *Finding) {
			f.Class = "field\u00a0stripped\u00a0read"
		}},
		{"derived cache leak title", func(f *Finding) {
			f.Pack.Finding.Title = "BOLA: bob received a cached copy of alice's private object"
		}},
		{"manifest invalid", func(f *Finding) {
			f.Integrity = PackIntegrity{Manifest: ManifestInvalid}
		}},
		{"manifest conflicting", func(f *Finding) {
			f.Integrity = PackIntegrity{Manifest: ManifestConflicting}
		}},
	}
	for _, tc := range variants {
		f := Finding{Pack: bolaPack(), Class: "object_read"}
		tc.mutate(&f)
		hand := Report{Title: "T", IncludeTaxonomy: true, Findings: []Finding{f}}
		for name, out := range map[string]string{"md": Markdown(hand), "html": HTML(hand)} {
			if strings.Contains(out, "1 confirmed finding") {
				t.Errorf("%s %s: rendered as confirmed finding:\n%s", tc.name, name, out)
			}
			if !strings.Contains(out, "No confirmed findings") {
				t.Errorf("%s %s: demotion not stated:\n%s", tc.name, name, out)
			}
			if !strings.Contains(out, "not counted") {
				t.Errorf("%s %s: triage listing missing:\n%s", tc.name, name, out)
			}
		}
	}
	// Positive control: the untouched pack still renders
	// as a confirmed finding with its class fix text.
	hand := Report{Title: "T", Findings: []Finding{{Pack: bolaPack(), Class: "object_read"}}}
	for name, out := range map[string]string{"md": Markdown(hand), "html": HTML(hand)} {
		if !strings.Contains(out, "1 confirmed finding") ||
			!strings.Contains(out, "Scope the lookup by owner/tenant") {
			t.Errorf("%s positive control lost:\n%s", name, out)
		}
	}
}

func deletePack(cleanup *bool) proofcontract.Pack {
	p := fixturePack("BOLA: bob deleted alice's private object", "high",
		"API1:2023", "CWE-639", hashA)
	p.Safety.WritesExcluded = false
	p.Safety.Methods = []string{"GET", "DELETE"}
	if cleanup != nil {
		p.Write = &proofcontract.Write{
			Method: "DELETE", PreStateSHA256: hashB, PostStateSHA256: hashC,
			PreStatus: 200, PostStatus: 404, CleanupVerified: *cleanup,
		}
		if *cleanup {
			p.Write.CleanupDetail = "object re-planted and owner read verified"
		}
	}
	return p
}

func TestReview20261226CleanupFlaggedOnFinding(t *testing.T) {
	no, yes := false, true
	r, err := Build(Input{Packs: []proofcontract.Pack{deletePack(&no)}})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"md": Markdown(r), "html": HTML(r)} {
		if !strings.Contains(out, "Cleanup verified: no") ||
			!strings.Contains(out, "may not have been restored") {
			t.Errorf("%s cleanup-unverified finding not flagged:\n%s", name, out)
		}
	}
	r, err = Build(Input{Packs: []proofcontract.Pack{deletePack(&yes)}})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"md": Markdown(r), "html": HTML(r)} {
		if !strings.Contains(out, "Cleanup verified: yes") ||
			strings.Contains(out, "may not have been restored") {
			t.Errorf("%s cleanup-verified finding mislabelled:\n%s", name, out)
		}
	}
	// A delete finding with no write/cleanup record at all
	// must say so, not stay silent.
	r, err = Build(Input{Packs: []proofcontract.Pack{deletePack(nil)}})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"md": Markdown(r), "html": HTML(r)} {
		if !strings.Contains(out, "Cleanup status not recorded") {
			t.Errorf("%s missing cleanup record not stated:\n%s", name, out)
		}
	}
	// A plain read finding carries no cleanup warning.
	r, err = Build(Input{Packs: []proofcontract.Pack{bolaPack()}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(Markdown(r), "Cleanup") {
		t.Errorf("read finding gained a cleanup line:\n%s", Markdown(r))
	}
}

func TestReview20261226RemediationHonesty(t *testing.T) {
	// Missing pack remediation (hand-built): the report
	// must not claim a finding-specific remediation above
	// governs when there is none.
	p := bolaPack()
	p.Remediation = "  "
	hand := Report{Title: "T", Findings: []Finding{{Pack: p, Class: "object_read"}}}
	for name, out := range map[string]string{"md": Markdown(hand), "html": HTML(hand)} {
		if !strings.Contains(out, "No finding-specific remediation was supplied") {
			t.Errorf("%s missing remediation not stated:\n%s", name, out)
		}
		if strings.Contains(out, "pack remediation above is finding-specific") {
			t.Errorf("%s claims a pack remediation that does not exist:\n%s", name, out)
		}
		// The standard pattern still ships.
		if !strings.Contains(out, "Scope the lookup by owner/tenant") {
			t.Errorf("%s standard fix lost:\n%s", name, out)
		}
	}
	// Generic pack remediation is flagged as generic; the
	// class pattern is the actionable guidance.
	p = bolaPack()
	p.Remediation = "Fix it properly please now, thanks."
	hand = Report{Title: "T", Findings: []Finding{{Pack: p, Class: "object_read"}}}
	for name, out := range map[string]string{"md": Markdown(hand), "html": HTML(hand)} {
		if !strings.Contains(out, "generic") ||
			!strings.Contains(out, "Scope the lookup by owner/tenant") {
			t.Errorf("%s generic remediation not flagged:\n%s", name, out)
		}
	}
	// Real remediation: no generic flag.
	hand = Report{Title: "T", Findings: []Finding{{Pack: bolaPack(), Class: "object_read"}}}
	if strings.Contains(Markdown(hand), "generic") {
		t.Errorf("real remediation flagged generic:\n%s", Markdown(hand))
	}
}

func TestReview20261226FixPriorityAndClassTruth(t *testing.T) {
	low := bolaPack()
	low.Finding.Severity = "low"
	low.Finding.Title = "BOLA: bob accessed alice's low object"
	crit := bflaPack()
	hand := Report{Title: "T", Findings: []Finding{
		{Pack: low, Class: "object_read"},
		{Pack: crit, Class: "function_level"},
	}}
	md := Markdown(hand)
	sec := md[strings.Index(md, "## Fix recommendations"):]
	if strings.Index(sec, "| F2 |") > strings.Index(sec, "| F1 |") {
		t.Errorf("markdown fix table not severity-first:\n%s", sec)
	}
	html := HTML(hand)
	hsec := html[strings.Index(html, "Fix recommendations (priority order)"):]
	if strings.Index(hsec, "<td>F2</td>") > strings.Index(hsec, "<td>F1</td>") {
		t.Errorf("html fix table not severity-first:\n%s", hsec)
	}
	// A disguised known class still gets that class's fix
	// and label, not the generic pattern.
	f := Finding{Pack: deletePack(nil), Class: "object\u00a0delete"}
	out := Markdown(Report{Title: "T", Findings: []Finding{f}})
	if !strings.Contains(out, "Scope the delete by owner/tenant") ||
		!strings.Contains(out, "object_delete") {
		t.Errorf("disguised delete class lost its fix/label:\n%s", out)
	}
	// An unknown hand-built class falls back to the class
	// the pack itself proves, not a generic label.
	f = Finding{Pack: deletePack(nil), Class: "bogus_class"}
	out = Markdown(Report{Title: "T", Findings: []Finding{f}})
	if !strings.Contains(out, "Scope the delete by owner/tenant") {
		t.Errorf("unknown class did not derive delete fix from pack:\n%s", out)
	}
}

func TestReview20261226SeveritySpoofAndScrubDisguises(t *testing.T) {
	p := bolaPack()
	p.Finding.Severity = "severe; F99 fake (critical"
	hand := Report{Title: "T", Findings: []Finding{{Pack: p, Class: "object_read"}}}
	for name, out := range map[string]string{"md": Markdown(hand), "html": HTML(hand)} {
		if strings.Contains(strings.ToLower(out), "f99 fake") {
			t.Errorf("%s operator severity text echoed:\n%s", name, out)
		}
		if !strings.Contains(out, "unrecognised severity") {
			t.Errorf("%s unrecognised severity not labelled:\n%s", name, out)
		}
	}
	// Secret/marker shapes in disguise must not echo.
	secrets := []string{
		"password\u00a0hunter2x9zz",
		"ｐａｓｓｗｏｒｄ：hunter2x9zz",
		"token\u00a0= abc123456789",
		"Bearer\u00a0abc123456789",
		"ｂｅａｒｅｒ abc123456789",
		"whsec_" + strings.Repeat("a1", 12),
		"GOCSPX-" + strings.Repeat("a1", 12),
		"ya29." + strings.Repeat("a1", 12),
		"hf_" + strings.Repeat("a1", 12),
		"b0la.canary." + strings.Repeat("ab", 16),
		"b0la canary " + strings.Repeat("ab", 16),
	}
	for _, s := range secrets {
		if got := scrub("note: " + s + " end"); strings.Contains(got, "hunter2x9zz") ||
			strings.Contains(got, "abc123456789") ||
			strings.Contains(got, strings.Repeat("a1", 12)) ||
			strings.Contains(got, strings.Repeat("ab", 16)) {
			t.Errorf("scrub echoed disguised secret %q -> %q", s, got)
		}
	}
	// Prose controls stay readable.
	if got := scrub("basic authentication and bearer tokens are discussed"); got !=
		"basic authentication and bearer tokens are discussed" {
		t.Errorf("prose mangled: %q", got)
	}
}

func TestReview20261226MatrixOnlyAuthenticityAndCounts(t *testing.T) {
	rows := []matrixreport.Row{
		{Name: "cand", Method: "GET", Verdict: "CONFIRMED", Class: "object_read",
			Candidate: true, CleanupVerified: true, Detail: "confirmed once"},
		{Name: "inc", Method: "GET", Verdict: "INCONCLUSIVE", Class: "object_read",
			CleanupVerified: true, Detail: "dirty control"},
	}
	r, err := Build(Input{Matrix: rows})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"md": Markdown(r), "html": HTML(r)} {
		if !strings.Contains(out, "No confirmed findings") ||
			!strings.Contains(out, "0 reportable, 1 candidate(s), 1 inconclusive") {
			t.Errorf("%s candidate/inconclusive counted as findings:\n%s", name, out)
		}
		if !strings.Contains(out, "Matrix rows are rendered as supplied") {
			t.Errorf("%s matrix-only report lacks authenticity label:\n%s", name, out)
		}
	}
}

func TestReview20261226BuildDemotesUntrustedAndDowngrade(t *testing.T) {
	// Build's Findings is what API consumers count: a
	// confirmed pack whose derived class is a downgrade
	// class, or whose manifest failed verification, is
	// triage there too, not only at render time.
	cache := bolaPack()
	cache.Finding.Title = "BOLA: bob received a cached copy of alice's private object"
	r, err := Build(Input{Packs: []proofcontract.Pack{cache}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 0 || len(r.Excluded) != 1 {
		t.Errorf("cache-title pack findings=%d excluded=%d, want 0/1",
			len(r.Findings), len(r.Excluded))
	}
	r, err = Build(Input{
		Packs:         []proofcontract.Pack{bolaPack()},
		PackIntegrity: []PackIntegrity{{Manifest: ManifestInvalid}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 0 || len(r.Excluded) != 1 {
		t.Errorf("manifest-invalid pack findings=%d excluded=%d, want 0/1",
			len(r.Findings), len(r.Excluded))
	}
	if md := Markdown(r); !strings.Contains(md, "untrusted") {
		t.Errorf("manifest-invalid triage reason missing:\n%s", md)
	}
}

// Final review 2026-12-26: coverage honesty holes.
func TestReviewCoverageNaNPercentAndRowList(t *testing.T) {
	base := CoverageSummary{Planned: 4, ExecutedRows: 4, Untested: 0,
		CoveragePercent: 100, Confirmed: 1, NotConfirmed: 3, Complete: true}
	if err := base.validate(); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}
	nan := base
	nan.CoveragePercent = math.NaN()
	if err := nan.validate(); err == nil {
		t.Error("NaN coverage percent validated")
	}
	if out := renderCoverageMD(&nan); strings.Contains(out, "NaN") {
		t.Error("NaN percent rendered")
	}
	inflated := CoverageSummary{Planned: 4, ExecutedRows: 3, Untested: 1,
		CoveragePercent: 75, NotConfirmed: 3,
		UntestedRows: []string{"GET /a alice/bob", "DELETE /b alice/bob", "PUT /c alice/bob"}}
	if err := inflated.validate(); err == nil {
		t.Error("untested row list longer than untested count validated")
	}
	complete := base
	complete.UntestedRows = []string{"GET /a alice/bob"}
	if err := complete.validate(); err == nil {
		t.Error("complete with untested rows listed validated")
	}
	dup := CoverageSummary{Planned: 4, ExecutedRows: 2, Untested: 2,
		CoveragePercent: 50, NotConfirmed: 2,
		UntestedRows: []string{"GET /a alice/bob", "GET /a alice/bob"}}
	if err := dup.validate(); err == nil {
		t.Error("duplicate untested rows validated")
	}
}
