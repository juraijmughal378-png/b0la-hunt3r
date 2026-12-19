package proofcontract

import (
	"encoding/json"
	"strings"
	"testing"
)

// Hardening 2026-12-19: adversarial variants around the
// wave-27 bar. A raw marker does not stop being the secret
// when it is upper-cased or percent-encoded; credentials
// do not stop leaking because they ride in a query string
// or fragment instead of userinfo; the finding class
// (OWASP/CWE/title) and the oracle verdict must agree with
// the reproduction attestation; and the safety attestation
// must bind to the actual scheme/port and identities.

const marker20261219 = "b0la-canary-0123456789abcdef0123456789abcdef"

func TestHardening20261219RawMarkerVariantsRejected(t *testing.T) {
	pct := "b0la-canary-%30%31%32%33%34%35%36%37%38%39abcdef0123456789abcdef"
	doublePct := strings.ReplaceAll(pct, "%", "%25")
	mutations := map[string]func(*Pack){
		"upper-case title":   func(p *Pack) { p.Finding.Title = strings.ToUpper(marker20261219) },
		"mixed-case prefix":  func(p *Pack) { p.Oracle.Detail = "B0La-CaNaRy-0123456789abcdef0123456789abcdef" },
		"upper hex only":     func(p *Pack) { p.Remediation = "b0la-canary-0123456789ABCDEF0123456789ABCDEF" },
		"pct-encoded in URL": func(p *Pack) { p.Exchanges[1].URL += "?m=" + pct },
		"double pct in URL":  func(p *Pack) { p.Exchanges[1].URL += "?m=" + doublePct },
		"pct-encoded title":  func(p *Pack) { p.Finding.Title = pct },
		"tool version":       func(p *Pack) { p.Tool.Version = marker20261219 },
		"accessed_as":        func(p *Pack) { p.Identities.AccessedAs = marker20261219 },
		"exchange role":      func(p *Pack) { p.Exchanges[1].Role = marker20261219 },
		"exchange method":    func(p *Pack) { p.Exchanges[1].Method = marker20261219 },
		"scope host":         func(p *Pack) { p.Safety.ScopeHosts = []string{marker20261219} },
	}
	for name, mutate := range mutations {
		pack := validPack()
		mutate(&pack)
		result := Validate(pack)
		if result.Valid {
			t.Errorf("%s: raw-marker variant accepted", name)
		}
		for _, prob := range result.Problems {
			if strings.Contains(strings.ToLower(prob), marker20261219) ||
				strings.Contains(prob, pct) {
				t.Errorf("%s: problem echoes marker variant: %q", name, prob)
			}
		}
	}
	// Marker-valued identities must not be echoed back in the
	// identity-mismatch problem, in any encoding.
	for name, identity := range map[string]string{
		"upper": strings.ToUpper(marker20261219),
		"pct":   pct,
	} {
		pack := validPack()
		pack.Exchanges[1].Identity = identity
		for _, prob := range Validate(pack).Problems {
			if strings.Contains(strings.ToLower(prob), marker20261219) ||
				strings.Contains(prob, pct) {
				t.Errorf("%s identity echoed in problem: %q", name, prob)
			}
		}
	}
	// The hash form stays legal in free text.
	pack := validPack()
	pack.Oracle.Detail = "canary-sha256:" + strings.Repeat("b", 64)
	if result := Validate(pack); !result.Valid {
		t.Fatalf("hash-form marker reference rejected: %v", result.Problems)
	}
}

func TestHardening20261219DuplicateAndCaseVariantKeys(t *testing.T) {
	data, err := json.Marshal(validPack())
	if err != nil {
		t.Fatal(err)
	}
	// Duplicate verdict injected into an otherwise canonical
	// pack: refused first, confirmed second (last-wins readers
	// would upgrade the finding).
	dup := strings.Replace(string(data),
		`"verdict":"confirmed"`,
		`"verdict":"refused","verdict":"confirmed"`, 1)
	// Case-variant key in the LAST exchange element.
	idx := strings.LastIndex(string(data), `"redacted"`)
	caseLast := string(data)[:idx] + `"REDACTED"` + string(data)[idx+len(`"redacted"`):]

	for name, raw := range map[string]string{
		"duplicate verdict in full pack": dup,
		"case-variant in last exchange":  caseLast,
		"unicode-escaped duplicate":      `{"schema_version":1,"schema\u005fversion":2}`,
		"unicode-escaped case variant":   `{"SCHEMA\u005fVERSION":1}`,
		"long-s fold key":                "{\"ſchema_version\":1}",
		"duplicate deep in safety":       `{"safety":{"methods":["GET"],"methods":["DELETE"]}}`,
		"duplicate same value":           `{"schema_version":1,"schema_version":1}`,
		"trailing-space key":             `{"schema_version ":1}`,
		"unknown nested in array":        `{"exchanges":[{"role":"accessed","surprise":1}]}`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: Parse accepted %q", name, raw)
		}
	}
}

func TestHardening20261219CredentialedURLsRejected(t *testing.T) {
	bad := map[string]string{
		"query access_token":   "https://api.example.test/items/42?access_token=SECRETVALUE",
		"query password":       "https://api.example.test/items/42?password=hunter2",
		"query API_KEY upper":  "https://api.example.test/items/42?API_KEY=xyz",
		"pct-encoded name":     "https://api.example.test/items/42?access%5ftoken=SECRET",
		"semicolon separator":  "https://api.example.test/items/42?x=1;access_token=SECRET",
		"fragment token":       "https://api.example.test/items/42#access_token=SECRET",
		"csrf token":           "https://api.example.test/items/42?csrf_token=abc123",
		"session id":           "https://api.example.test/items/42?session_id=abc123",
		"aws signature":        "https://api.example.test/items/42?X-Amz-Signature=deadbeef",
		"empty userinfo":       "https://@api.example.test/items/42",
		"colon userinfo":       "https://:pass@api.example.test/items/42",
		"pct-encoded userinfo": "https://bob%40evil.test@api.example.test/items/42",
	}
	for name, u := range bad {
		pack := validPack()
		pack.Exchanges[1].URL = u
		result := Validate(pack)
		if result.Valid {
			t.Errorf("%s: credentialed URL %q accepted", name, u)
		}
		for _, prob := range result.Problems {
			if strings.Contains(prob, "SECRET") || strings.Contains(prob, "hunter2") {
				t.Errorf("%s: problem echoes credential value: %q", name, prob)
			}
		}
	}
	good := map[string]string{
		"benign query":              "https://api.example.test/items/42?page=2&view=full",
		"token_type is not a token": "https://api.example.test/items/42?token_type=bearer",
		"redacted placeholder":      "https://api.example.test/items/42?access_token=REDACTED",
		"empty credential param":    "https://api.example.test/items/42?access_token=",
		"monkey is not a key":       "https://api.example.test/items/42?monkey=banana",
	}
	for name, u := range good {
		pack := validPack()
		pack.Exchanges[1].URL = u
		if result := Validate(pack); !result.Valid {
			t.Errorf("%s: URL %q rejected: %v", name, u, result.Problems)
		}
	}
}

func TestHardening20261219ClassAndVerdictBinding(t *testing.T) {
	for name, owasp := range map[string]string{
		"garbage":      "banana",
		"out of range": "API11:2023",
		"bad year":     "API1:1999",
		"empty":        "",
	} {
		pack := validPack()
		pack.Finding.OWASP = owasp
		if result := Validate(pack); result.Valid {
			t.Errorf("owasp %s (%q) accepted", name, owasp)
		}
	}
	for name, cwe := range map[string]string{
		"garbage":  "banana",
		"empty":    "",
		"zero":     "CWE-0",
		"bare num": "639",
	} {
		pack := validPack()
		pack.Finding.CWE = cwe
		if result := Validate(pack); result.Valid {
			t.Errorf("cwe %s (%q) accepted", name, cwe)
		}
	}
	// Case/padding/scrub-suffix spellings are tolerated like
	// severity spelling (downstream scrubbers append the
	// canary hash form); the category itself must be real.
	pack := validPack()
	pack.Finding.OWASP = " api1:2023 canary-sha256:" + strings.Repeat("b", 64)
	pack.Finding.CWE = " cwe-639 "
	if result := Validate(pack); !result.Valid {
		t.Fatalf("normalised OWASP/CWE spelling rejected: %v", result.Problems)
	}
	// Title class and OWASP mapping must agree.
	mismatch := map[string]func(*Pack){
		"BFLA title, API1 mapping": func(p *Pack) {
			p.Finding.Title = "BFLA: bob achieved a privileged function"
		},
		"BOLA title, API5 mapping": func(p *Pack) {
			p.Finding.Title = "BOLA: bob accessed alice's private object"
			p.Finding.OWASP = "API5:2023"
			p.Finding.CWE = "CWE-863"
		},
		"lowercase bfla, API1 mapping": func(p *Pack) {
			p.Finding.Title = "bfla: bob achieved a privileged function"
		},
	}
	for name, mutate := range mismatch {
		pack := validPack()
		mutate(&pack)
		if result := Validate(pack); result.Valid {
			t.Errorf("%s: class/mapping mismatch accepted", name)
		}
	}
	pack = validPack()
	pack.Finding.Title = "BFLA: bob achieved a privileged function"
	pack.Finding.OWASP = "API5:2023"
	pack.Finding.CWE = "CWE-863"
	if result := Validate(pack); !result.Valid {
		t.Fatalf("consistent BFLA pack rejected: %v", result.Problems)
	}

	// Verdict spelling is exact. (second_run_confirmed on a
	// non-confirmed verdict is tolerated established
	// semantics: downstream refused/inconclusive packs carry
	// it, so it is not a contract violation.)
	for _, verdict := range []string{"Confirmed", "CONFIRMED", " confirmed "} {
		pack := validPack()
		pack.Oracle.Verdict = verdict
		if result := Validate(pack); result.Valid {
			t.Errorf("verdict %q accepted", verdict)
		}
	}
	for _, verdict := range []string{VerdictRefused, VerdictInconclusive} {
		pack := validPack()
		pack.Oracle.Verdict = verdict
		pack.Reproduction = Reproduction{Runs: 2, SecondRunConfirmed: false}
		if result := Validate(pack); !result.Valid {
			t.Errorf("%s verdict, unconfirmed second run rejected: %v", verdict, result.Problems)
		}
	}
}

func TestHardening20261219AttestationBinding(t *testing.T) {
	// A scope entry naming the scheme's default port covers
	// the implicit-port URL, and only that scheme.
	pack := validPack()
	pack.Safety.ScopeHosts = []string{"api.example.test:443"}
	if result := Validate(pack); !result.Valid {
		t.Fatalf("scope host:443 vs implicit https rejected: %v", result.Problems)
	}
	pack = validPack()
	pack.Safety.ScopeHosts = []string{"api.example.test:443"}
	for i := range pack.Exchanges {
		pack.Exchanges[i].URL = "http://api.example.test/items/42"
	}
	if result := Validate(pack); result.Valid {
		t.Fatal("scope host:443 attested implicit http (port 80) traffic")
	}
	pack = validPack()
	pack.Safety.ScopeHosts = []string{"api.example.test:443"}
	for i := range pack.Exchanges {
		pack.Exchanges[i].URL = "https://api.example.test:80/items/42"
	}
	if result := Validate(pack); result.Valid {
		t.Fatal("scope host:443 attested https on explicit port 80")
	}
	// Wildcard/scheme scope entries attest nothing.
	for _, scope := range []string{"*.example.test", "https://api.example.test"} {
		pack := validPack()
		pack.Safety.ScopeHosts = []string{scope}
		if result := Validate(pack); result.Valid {
			t.Errorf("scope entry %q attested api.example.test", scope)
		}
	}
	// Identities differing only by case or padding are not
	// two identities.
	pack = validPack()
	pack.Identities.Owner = "Alice"
	pack.Identities.AccessedAs = "alice"
	for i := range pack.Exchanges {
		if pack.Exchanges[i].Role == RoleOwnerBaseline {
			pack.Exchanges[i].Identity = "Alice"
		} else {
			pack.Exchanges[i].Identity = "alice"
		}
	}
	if result := Validate(pack); result.Valid {
		t.Fatal("case-variant identities accepted as distinct")
	}
	pack = validPack()
	pack.Identities.AccessedAs = " alice "
	if result := Validate(pack); result.Valid {
		t.Fatal("padded duplicate identity accepted as distinct")
	}
	// Declared-but-unused write methods do not break a
	// writes-excluded attestation; lowercase method spelling
	// in the attestation and exchanges binds.
	pack = validPack()
	pack.Safety.Methods = []string{"get", "delete"}
	for i := range pack.Exchanges {
		pack.Exchanges[i].Method = "get"
	}
	if result := Validate(pack); !result.Valid {
		t.Fatalf("lowercase methods / unused write declaration rejected: %v", result.Problems)
	}
}
