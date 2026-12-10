package proofcontract

import "testing"

// Speed is an official requirement (2026-12-05): pack
// validation must stay cheap in CI over many packs.
func BenchmarkValidate(b *testing.B) {
	pack := validPack()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if result := Validate(pack); !result.Valid {
			b.Fatalf("invalid: %v", result.Problems)
		}
	}
}

// Property: breaking any single load-bearing field of a
// valid pack makes it invalid — no field is decorative.
func TestPropertySingleFieldMutationsInvalidate(t *testing.T) {
	mutations := map[string]func(*Pack){
		"schema version":    func(p *Pack) { p.SchemaVersion = 99 },
		"tool name":         func(p *Pack) { p.Tool.Name = "" },
		"severity":          func(p *Pack) { p.Finding.Severity = "severe" },
		"owasp mapping":     func(p *Pack) { p.Finding.OWASP = "" },
		"owner identity":    func(p *Pack) { p.Identities.Owner = "" },
		"accessed identity": func(p *Pack) { p.Identities.AccessedAs = p.Identities.Owner },
		"canary hash":       func(p *Pack) { p.Canary.MarkerSHA256 = "raw-marker" },
		"exchange role":     func(p *Pack) { p.Exchanges[0].Role = "other" },
		"exchange host":     func(p *Pack) { p.Exchanges[0].URL = "https://outside.example.test/x" },
		"request hash":      func(p *Pack) { p.Exchanges[0].RequestSHA256 = "xyz" },
		"redacted flag":     func(p *Pack) { p.Exchanges[0].Redacted = false },
		"oracle verdict":    func(p *Pack) { p.Oracle.Verdict = "probably" },
		"oracle rule":       func(p *Pack) { p.Oracle.Rule = "" },
		"reproduction runs": func(p *Pack) { p.Reproduction.Runs = 1 },
		"second run":        func(p *Pack) { p.Reproduction.SecondRunConfirmed = false },
		"scope hosts":       func(p *Pack) { p.Safety.ScopeHosts = nil },
		"redirects":         func(p *Pack) { p.Safety.RedirectsFollowed = true },
		"redaction attest":  func(p *Pack) { p.Redaction.Attested = false },
		"redaction fields":  func(p *Pack) { p.Redaction.Fields = nil },
		"remediation":       func(p *Pack) { p.Remediation = "" },
	}
	for name, mutate := range mutations {
		pack := validPack()
		mutate(&pack)
		if result := Validate(pack); result.Valid {
			t.Fatalf("mutation %q left pack valid", name)
		}
	}
}
