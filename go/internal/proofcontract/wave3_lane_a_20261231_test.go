package proofcontract

import (
	"strings"
	"testing"
)

// Wave3 lane A adversarial hardening, 2026-12-31:
// pack text fields must not carry control/ANSI or
// invisible tag characters into rendered reports.
// proof.field already refused controls; the title,
// tool version and identities did not.

func TestWave3PackTextControlsRefused(t *testing.T) {
	cases := map[string]func(*Pack){
		"title-ansi-newline": func(p *Pack) {
			p.Finding.Title = "x\x1b[31m\nFAKE VALID"
		},
		"tool-version-ansi": func(p *Pack) { p.Tool.Version = "1.0\x1b[31m" },
		"tool-name-tag":     func(p *Pack) { p.Tool.Name = "B0LA\U000e0041" },
		"identity-tag": func(p *Pack) {
			p.Identities.Owner = "alice\U000e0041"
			p.Exchanges[0].Identity = "alice\U000e0041"
		},
		"identity-vs": func(p *Pack) {
			p.Identities.Owner = "alice\ufe0f"
			p.Exchanges[0].Identity = "alice\ufe0f"
		},
		"detail-ansi": func(p *Pack) {
			p.Oracle.Detail = "confirmed\x1b[2J"
		},
		"remediation-esc": func(p *Pack) {
			p.Remediation = "scope it \x1b[31mnow"
		},
		"rule-esc": func(p *Pack) {
			p.Oracle.Rule = "canary_marker_match\x1b[31m"
		},
	}
	for name, mutate := range cases {
		pack := validPack()
		mutate(&pack)
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: pack with control/invisible text validated", name)
		}
	}
	// Positive controls: the untouched pack, and long
	// prose carrying newline/tab, still validate.
	if res := Validate(validPack()); !res.Valid {
		t.Fatalf("control pack rejected: %v", res.Problems)
	}
	pack := validPack()
	pack.Remediation = "Scope lookups by caller identity.\n\tAdd a regression test."
	pack.Oracle.Detail = "marker hash matched\nsecond run confirmed"
	if res := Validate(pack); !res.Valid {
		t.Fatalf("multiline prose pack rejected: %v", res.Problems)
	}
	// Recorded-data whitespace is data, not injection:
	// the evidence builder seals hostile labels/methods
	// carrying newlines and renderers escape them.
	pack = validPack()
	pack.Identities.Owner = "alice\n- forged: yes"
	pack.Exchanges[0].Identity = pack.Identities.Owner
	pack.Finding.Title = "Cross-identity read\nforged"
	if res := Validate(pack); !res.Valid {
		t.Fatalf("recorded-newline pack rejected: %v", res.Problems)
	}
	// Bidi format in a recorded label likewise stays
	// valid at the contract layer: the evidence
	// builder seals it and renderers strip it
	// (evidence lane M), so Validate must not refuse
	// the producer's own pack.
	pack = validPack()
	pack.Identities.Owner = "alice\u202eevil"
	pack.Exchanges[0].Identity = pack.Identities.Owner
	if res := Validate(pack); !res.Valid {
		t.Fatalf("recorded-bidi pack rejected: %v", res.Problems)
	}
	// Problems themselves never echo raw controls,
	// however hostile the quoted fields are.
	pack = validPack()
	pack.Exchanges[0].Role = "owner\x1b[31m\nFAKE"
	pack.Exchanges[0].Identity = "mallory\x1b[31m"
	pack.Finding.Severity = "high\x1b[31m"
	res := Validate(pack)
	if res.Valid {
		t.Fatal("hostile pack validated")
	}
	for _, problem := range res.Problems {
		if strings.ContainsAny(problem, "\x1b\n") {
			t.Fatalf("problem echoes raw controls: %q", problem)
		}
	}
}
