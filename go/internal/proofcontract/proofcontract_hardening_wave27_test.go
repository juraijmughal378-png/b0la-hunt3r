package proofcontract

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Hardening wave 27 (2026-12-17): the contract said the
// marker appears only as a hash, but free-text fields could
// carry the raw marker straight through Validate (and the
// problem strings echoed identity values verbatim);
// exchange URLs could use non-http schemes or embed
// credentials; blank list entries satisfied the
// scope/methods/redaction attestations; duplicate or
// case-variant JSON keys made the same bytes parse
// differently in different readers.

const wave27Marker = "b0la-canary-0123456789abcdef0123456789abcdef"

func TestWave27RawMarkerAnywhereRejectedAndNotEchoed(t *testing.T) {
	mutations := map[string]func(*Pack){
		"title":       func(p *Pack) { p.Finding.Title = "leak " + wave27Marker },
		"rule":        func(p *Pack) { p.Oracle.Rule = wave27Marker },
		"detail":      func(p *Pack) { p.Oracle.Detail = "saw " + wave27Marker },
		"remediation": func(p *Pack) { p.Remediation = "remove " + wave27Marker },
		"owner":       func(p *Pack) { p.Identities.Owner = wave27Marker },
		"url query":   func(p *Pack) { p.Exchanges[1].URL += "?m=" + wave27Marker },
		"redact field": func(p *Pack) {
			p.Redaction.Fields = []string{wave27Marker}
		},
		"tool name": func(p *Pack) { p.Tool.Name = wave27Marker },
	}
	for name, mutate := range mutations {
		pack := validPack()
		mutate(&pack)
		result := Validate(pack)
		if result.Valid {
			t.Errorf("%s: raw marker in pack accepted", name)
		}
		for _, prob := range result.Problems {
			if strings.Contains(prob, wave27Marker) {
				t.Errorf("%s: problem echoes raw marker: %q", name, prob)
			}
		}
	}
	// Identity mismatch problem must not echo a marker-valued
	// identity either.
	pack := validPack()
	pack.Exchanges[1].Identity = wave27Marker
	for _, prob := range Validate(pack).Problems {
		if strings.Contains(prob, wave27Marker) {
			t.Fatalf("problem echoes raw marker identity: %q", prob)
		}
	}
}

func TestWave27ExchangeURLSchemeUserinfoAndScopeCanonical(t *testing.T) {
	bad := map[string]string{
		"ftp scheme":       "ftp://api.example.test/items/42",
		"file scheme":      "file://api.example.test/items/42",
		"credentials":      "https://bob:hunter2@api.example.test/items/42",
		"userinfo only":    "https://bob@api.example.test/items/42",
		"non-default port": "https://api.example.test:8443/items/42",
		"scope suffix":     "https://api.example.test.evil.test/items/42",
		"scope prefix":     "https://evilapi.example.test/items/42",
	}
	for name, u := range bad {
		pack := validPack()
		pack.Exchanges[1].URL = u
		if result := Validate(pack); result.Valid {
			t.Errorf("%s: URL %q accepted", name, u)
		}
	}
	good := map[string]func(*Pack){
		"explicit default port": func(p *Pack) {
			p.Exchanges[1].URL = "https://api.example.test:443/items/42"
		},
		"trailing dot host": func(p *Pack) {
			p.Exchanges[1].URL = "https://api.example.test./items/42"
		},
		"uppercase host and scheme": func(p *Pack) {
			p.Exchanges[1].URL = "HTTPS://API.EXAMPLE.TEST/items/42"
		},
		"scope names the port": func(p *Pack) {
			p.Safety.ScopeHosts = []string{"api.example.test:8443"}
			for i := range p.Exchanges {
				p.Exchanges[i].URL = "https://api.example.test:8443/items/42"
			}
		},
		"scope trailing dot + case": func(p *Pack) {
			p.Safety.ScopeHosts = []string{"API.example.test."}
		},
	}
	for name, mutate := range good {
		pack := validPack()
		mutate(&pack)
		if result := Validate(pack); !result.Valid {
			t.Errorf("%s: rejected: %v", name, result.Problems)
		}
	}
}

func TestWave27BlankListEntriesDoNotAttest(t *testing.T) {
	pack := validPack()
	pack.Safety.ScopeHosts = []string{""}
	problemsContain(t, pack, "scope_hosts must name at least one")

	pack = validPack()
	pack.Safety.Methods = []string{"  "}
	problemsContain(t, pack, "methods must name at least one")

	pack = validPack()
	pack.Redaction.Fields = []string{"", " "}
	problemsContain(t, pack, "redaction.fields must name")

	// A blank entry alongside a real one is still a defect in
	// the attestation, not silently ignored.
	pack = validPack()
	pack.Redaction.Fields = []string{"authorization", ""}
	if result := Validate(pack); result.Valid {
		t.Fatal("blank redaction field entry accepted")
	}
	pack = validPack()
	pack.Safety.ScopeHosts = []string{"api.example.test", " "}
	if result := Validate(pack); result.Valid {
		t.Fatal("blank scope host entry accepted")
	}
	// Severity spelling is case/space tolerant like the other
	// trimmed fields (pinned).
	pack = validPack()
	pack.Finding.Severity = " High "
	if result := Validate(pack); !result.Valid {
		t.Fatalf("severity with padding rejected: %v", result.Problems)
	}
	// Negative reproduction runs are nonsense in any verdict.
	pack = validPack()
	pack.Oracle.Verdict = VerdictRefused
	pack.Reproduction = Reproduction{Runs: -1, SecondRunConfirmed: false}
	if result := Validate(pack); result.Valid {
		t.Fatal("negative reproduction.runs accepted")
	}
}

func TestWave27ParseDuplicateAndCaseVariantKeysRejected(t *testing.T) {
	data, err := json.Marshal(validPack())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err != nil {
		t.Fatalf("canonical pack must parse: %v", err)
	}
	for name, raw := range map[string]string{
		"duplicate top-level": `{"schema_version":2,"schema_version":1}`,
		"duplicate nested":    `{"oracle":{"verdict":"refused","verdict":"confirmed"}}`,
		"duplicate in array":  `{"exchanges":[{"role":"accessed","role":"reproduction"}]}`,
		"case-variant key":    `{"SCHEMA_VERSION":1}`,
		"case-variant nested": `{"oracle":{"VERDICT":"confirmed"}}`,
		"empty":               ``,
		"null":                `null`,
		"array":               `[]`,
		"bom":                 "\xef\xbb\xbf{}",
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: Parse accepted %q", name, raw)
		}
	}
}

func TestWave27ValidateDeterministicAndNonMutating(t *testing.T) {
	pack := validPack()
	pack.Finding.Severity = "severe"
	pack.Exchanges[1].Identity = "mallory"
	before := validPack()
	before.Finding.Severity = "severe"
	before.Exchanges[1].Identity = "mallory"
	r1, r2 := Validate(pack), Validate(pack)
	if !reflect.DeepEqual(r1, r2) {
		t.Fatalf("Validate not deterministic: %v vs %v", r1, r2)
	}
	if !reflect.DeepEqual(pack, before) {
		t.Fatal("Validate mutated its input")
	}
	for i := 1; i < len(r1.Problems); i++ {
		if r1.Problems[i-1] >= r1.Problems[i] {
			t.Fatalf("problems not strictly sorted/unique: %v", r1.Problems)
		}
	}
	// Boundary statuses: 100 and 599 pass the status rule,
	// 99 and 600 fail it.
	for status, ok := range map[int]bool{99: false, 100: true, 599: true, 600: false} {
		p := validPack()
		p.Exchanges[0].Status = status
		result := Validate(p)
		if ok && !result.Valid {
			t.Errorf("status %d rejected: %v", status, result.Problems)
		}
		if !ok && result.Valid {
			t.Errorf("status %d accepted", status)
		}
	}
}
