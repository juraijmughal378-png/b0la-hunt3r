package proofcontract

import (
	"strings"
	"testing"
)

// Lane M 2026-12-25: rule/verdict disguises. A known
// refusal rule spelled with invisible format characters,
// fullwidth letters or Cyrillic lookalikes read as the
// refusal rule to a human reviewer but slipped the
// verdict/rule binding, so a confirmed pack could carry
// it. Every spelling must bind like the canonical name.
func laneMPack() Pack {
	h := strings.Repeat("a", 64)
	return Pack{
		SchemaVersion: 2, GeneratedAt: "2026-12-25T10:00:00Z",
		Tool:       Tool{Name: "b0la-hunt3r", Version: "0.1.0"},
		Finding:    Finding{Title: "BOLA: bob accessed alice's private object", Severity: "high", OWASP: "API1:2023", CWE: "CWE-639"},
		Identities: Identities{Owner: "alice", AccessedAs: "bob"},
		Canary:     Canary{MarkerSHA256: h},
		Proof:      &Proof{Kind: "canary_marker", ValueSHA256: h},
		Exchanges: []Exchange{
			{Role: RoleOwnerBaseline, Identity: "alice", Method: "GET", URL: "https://lab.example.com/api/notes/1", Status: 200, RequestSHA256: h, ResponseSHA256: h, Redacted: true},
			{Role: RoleAccessed, Identity: "bob", Method: "GET", URL: "https://lab.example.com/api/notes/1", Status: 200, RequestSHA256: h, ResponseSHA256: h, Redacted: true},
			{Role: RoleReproduction, Identity: "bob", Method: "GET", URL: "https://lab.example.com/api/notes/1", Status: 200, RequestSHA256: h, ResponseSHA256: h, Redacted: true},
		},
		Oracle:       Oracle{Verdict: "confirmed", Rule: "canary_marker_match", Detail: "x"},
		Reproduction: Reproduction{Runs: 2, SecondRunConfirmed: true},
		Safety:       Safety{ScopeHosts: []string{"lab.example.com"}, Methods: []string{"GET"}, WritesExcluded: true},
		Redaction:    Redaction{Attested: true, Fields: []string{"authorization"}},
		Remediation:  "fix",
	}
}

func TestLaneMRuleDisguisesBind(t *testing.T) {
	if res := Validate(laneMPack()); !res.Valid {
		t.Fatalf("baseline pack invalid: %v", res.Problems)
	}
	for name, rule := range map[string]string{
		"zero-width":   "access\u200b_refused",
		"soft-hyphen":  "shared\u00adbaseline",
		"bidi":         "access\u202e_refused",
		"fullwidth":    "ａｃｃｅｓｓ＿ｒｅｆｕｓｅｄ",
		"cyrillic":     "\u0430ccess_refused",
		"greek":        "shared_b\u03b1seline",
		"confirmingZW": "canary\u200b_marker_match",
	} {
		if got := NormalizeRuleName(rule); got != "access_refused" &&
			got != "shared_baseline" && got != "canary_marker_match" {
			t.Errorf("%s: NormalizeRuleName(%q) = %q, want a canonical known rule", name, rule, got)
		}
		pack := laneMPack()
		pack.Oracle.Rule = rule
		if strings.Contains(rule, "canary") {
			continue // confirming rule beside confirmed is consistent
		}
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: confirmed pack carrying disguised refusal rule %q validated", name, rule)
		}
	}
	// A disguised confirming rule beside a refused
	// verdict binds the other way too.
	pack := laneMPack()
	pack.Oracle.Verdict = "refused"
	pack.Oracle.Rule = "canary\u200b_marker_match"
	if res := Validate(pack); res.Valid {
		t.Error("refused pack carrying disguised confirming rule validated")
	}
}

// Title/OWASP class disguises: only the exact "bfla:"
// prefix was checked, so a dash, a zero-width space or a
// contradicting OWASP suffix mislabelled the class.
func TestLaneMTitleAndOWASPClassDisguises(t *testing.T) {
	for name, mutate := range map[string]func(*Pack){
		"bfla-dash": func(p *Pack) { p.Finding.Title = "BFLA - bob achieved an admin function" },
		"bfla-zw":   func(p *Pack) { p.Finding.Title = "BFLA\u200b: bob achieved an admin function" },
		"owasp-suffix-function": func(p *Pack) {
			p.Finding.OWASP = "API1:2023 Broken Function Level Authorization"
		},
		"bola-title-api5": func(p *Pack) { p.Finding.OWASP = "API5:2023" },
	} {
		pack := laneMPack()
		mutate(&pack)
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: class-mislabelled pack validated", name)
		}
	}
	// The honest spellings still validate.
	pack := laneMPack()
	pack.Finding.OWASP = "API1:2023 Broken Object Level Authorization"
	if res := Validate(pack); !res.Valid {
		t.Errorf("honest OWASP suffix rejected: %v", res.Problems)
	}
}

// Identities differing only by invisible format
// characters are one identity: a self-replay spelled
// "alice\u200b" must not confirm.
func TestLaneMIdentityFormatCharDisguise(t *testing.T) {
	pack := laneMPack()
	pack.Identities.AccessedAs = "alice\u200b"
	pack.Exchanges[1].Identity = "alice\u200b"
	pack.Exchanges[2].Identity = "alice\u200b"
	if res := Validate(pack); res.Valid {
		t.Error("owner/accessed-as differing only by a zero-width space validated")
	}
}
