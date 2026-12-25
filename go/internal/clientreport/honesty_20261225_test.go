package clientreport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Lane H 2026-12-25: disguised spellings of a known
// non-confirming rule (NBSP/em-space/fullwidth/slash/
// colon/variation-selector/combining/homoglyph/unicode
// hyphen) beside a confirmed verdict counted as a finding
// in packs and as reportable/candidate in matrix rows,
// and a disguised downgrade class made a cache-leak row
// reportable. A hand-built Report also rendered refused
// and non-confirming packs as confirmed findings,
// duplicates double-counted in the severity table.
var disguisedNonConfirmingRules = []string{
	"graphql\u00a0binding\u00a0mismatch",
	"graphql\u2003binding\u2003mismatch",
	"ｇｒａｐｈｑｌ＿ｂｉｎｄｉｎｇ＿ｍｉｓｍａｔｃｈ",
	"graphql/binding/mismatch",
	"graphql:binding:mismatch",
	"graphql\ufe0fbinding_mismatch",
	"graphql\u0301_binding_mismatch",
	"shared\u00a0baseline",
	"access\u2010refused",
	"access\u2212refused",
	"аccess_refused", // Cyrillic а
}

func TestLaneHDisguisedRulePackRejected(t *testing.T) {
	for _, rule := range disguisedNonConfirmingRules {
		p := bolaPack()
		p.Oracle.Rule = rule
		if _, err := Build(Input{Packs: []proofcontract.Pack{p}}); err == nil {
			t.Errorf("confirmed pack with disguised non-confirming rule %q built as finding", rule)
		}
	}
	// Mirror: disguised confirming rule beside a refusal
	// must not bury the finding silently.
	p := bolaPack()
	p.Oracle.Verdict = proofcontract.VerdictRefused
	p.Oracle.Rule = "canary\u00a0marker\u00a0match"
	if _, err := Build(Input{Packs: []proofcontract.Pack{p}}); err == nil {
		t.Errorf("refused pack with disguised confirming rule built clean")
	}
	// Free-text rules still bind nothing.
	p = bolaPack()
	p.Oracle.Rule = "operator prose: marker seen twice, controls clean"
	r, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err != nil || len(r.Findings) != 1 {
		t.Errorf("free-text rule pack findings=%d err=%v, want 1/nil", len(r.Findings), err)
	}
}

func TestLaneHDisguisedRuleAndClassMatrixDemoted(t *testing.T) {
	for _, rule := range disguisedNonConfirmingRules {
		rows := []matrixreport.Row{
			{Name: "x", Kind: "read", Method: "GET", Verdict: "CONFIRMED",
				Class: "object_read", Rule: rule, Reportable: true, CleanupVerified: true},
			{Name: "y", Kind: "read", Method: "GET", Verdict: "CONFIRMED",
				Class: "object_read", Rule: rule, Candidate: true, CleanupVerified: true},
		}
		r, err := Build(Input{Packs: []proofcontract.Pack{bolaPack()}, Matrix: rows})
		if err != nil {
			t.Fatal(err)
		}
		rep, cand, _, _, _ := r.matrixCounts()
		if rep != 0 || cand != 0 {
			t.Errorf("rule %q matrix rep=%d cand=%d, want 0/0", rule, rep, cand)
		}
		for name, out := range map[string]string{"md": Markdown(r), "html": HTML(r)} {
			if strings.Contains(out, "1 reportable") || strings.Contains(out, "2 reportable") {
				t.Errorf("%s rule %q rendered reportable", name, rule)
			}
		}
	}
	for _, class := range []string{
		"cache\u00a0leak", "ｃａｃｈｅ＿ｌｅａｋ", "cache/leak",
		"field\u00a0stripped\u00a0read",
	} {
		rows := []matrixreport.Row{{Name: "x", Method: "GET", Verdict: "CONFIRMED",
			Class: class, Rule: "canary_marker_match", Reportable: true, CleanupVerified: true}}
		r, err := Build(Input{Packs: []proofcontract.Pack{bolaPack()}, Matrix: rows})
		if err != nil {
			t.Fatal(err)
		}
		if rep, _, _, _, _ := r.matrixCounts(); rep != 0 {
			t.Errorf("disguised downgrade class %q reportable", class)
		}
	}
}

func TestLaneHHandBuiltReportDemotedAndDeduped(t *testing.T) {
	nonConfirming := bolaPack()
	nonConfirming.Oracle.Rule = "graphql\u00a0binding\u00a0mismatch"
	nonConfirming.Finding.Severity = "critical"
	nonConfirming.Finding.Title = "BOLA: bob accessed alice's relabelled object"
	nonConfirming.Canary.MarkerSHA256 = hashC
	refused := bflaPack()
	refused.Oracle.Verdict = proofcontract.VerdictRefused
	real := bolaPack()
	hand := Report{Title: "T", IncludeTaxonomy: true, Findings: []Finding{
		{Pack: nonConfirming, Class: "object_read"},
		{Pack: refused, Class: "function_level"},
		{Pack: real, Class: "object_read"},
		{Pack: real, Class: "object_read"}, // duplicate copy
	}}
	for name, out := range map[string]string{"md": Markdown(hand), "html": HTML(hand)} {
		if strings.Contains(out, "2 confirmed finding") ||
			strings.Contains(out, "4 confirmed finding") {
			t.Errorf("%s hand-built demoted/duplicate packs counted:\n%s", name, out)
		}
		if !strings.Contains(out, "1 confirmed finding") {
			t.Errorf("%s real finding lost:\n%s", name, out)
		}
		if !strings.Contains(out, "does not confirm a finding") {
			t.Errorf("%s demoted pack not explained in triage:\n%s", name, out)
		}
		if !strings.Contains(out, "Not classified and not counted") {
			t.Errorf("%s taxonomy exclusion missing:\n%s", name, out)
		}
	}
	md := Markdown(hand)
	if strings.Contains(md, "| critical | 1 |") || !strings.Contains(md, "| high | 1 |") {
		t.Errorf("severity table inflated by demoted critical pack:\n%s", md)
	}
	if !strings.Contains(md, "1 duplicate evidence pack(s)") {
		t.Errorf("duplicate hand-built finding not stated:\n%s", md)
	}
	// Receiver not mutated.
	if len(hand.Findings) != 4 || len(hand.Excluded) != 0 {
		t.Errorf("render mutated hand-built report: findings=%d excluded=%d",
			len(hand.Findings), len(hand.Excluded))
	}
}

// Held probes, pinned: HTML/Markdown injection via
// finding fields, severity disguises, fix presence.
func TestLaneHInjectionAndFixPresenceHeld(t *testing.T) {
	p := bolaPack()
	p.Finding.Title = "x\n\n## Fake\n<script>alert(1)</script> [click](https://evil.example) ![i](https://evil.example/x.png)"
	p.Remediation = "fix\n\n# Pwned\n<img src=x onerror=alert(1)> scope by owner"
	p.Oracle.Detail = "[x](https://evil.example) <img src=x onerror=alert(1)>"
	r, err := Build(Input{Packs: []proofcontract.Pack{p},
		Title: "<script>alert(2)</script>", Client: "[x](https://evil.example)"})
	if err != nil {
		t.Fatal(err)
	}
	md, html := Markdown(r), HTML(r)
	for _, bad := range []string{"<script>", "\n## Fake", "[click](https://", "![i](", "\n# Pwned"} {
		if strings.Contains(md, bad) {
			t.Errorf("markdown injection %q survived", bad)
		}
	}
	for _, bad := range []string{"<script>alert", "<img", "<svg"} {
		if strings.Contains(html, bad) {
			t.Errorf("html injection %q survived", bad)
		}
	}
	// Every class, known or hand-built unknown, renders a
	// standard fix pattern; empty remediation is rejected.
	for _, class := range []string{
		"object_read", "object_write", "object_delete",
		"function_level", "state_transition", "cache_leak",
		"access_control", "bogus_class", "",
	} {
		if recs := fixRecommendations(class); len(recs) < 3 {
			t.Errorf("class %q fix recommendations = %d, want >=3", class, len(recs))
		}
	}
	p2 := bolaPack()
	p2.Remediation = "\u200b\u200b\u200b"
	if _, err := Build(Input{Packs: []proofcontract.Pack{p2}}); err == nil {
		t.Errorf("invisible-only remediation accepted")
	}
	// Fullwidth severity is rejected by the contract, not
	// silently counted; padded upper-case canonicalises.
	p3 := bolaPack()
	p3.Finding.Severity = "ｃｒｉｔｉｃａｌ"
	if _, err := Build(Input{Packs: []proofcontract.Pack{p3}}); err == nil {
		t.Errorf("fullwidth severity accepted")
	}
}
