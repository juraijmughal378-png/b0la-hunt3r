package proofcontract

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Review 2026-12-26 (wave 2): hand-edited pack disguises
// that still validated as confirmed. Lane M folded
// zero-width/fullwidth/Cyrillic rule spellings; this lane
// found the next ring: variation selectors and combining
// marks (invisible, not Cf), enclosed/mathematical
// letters, Unicode hyphen/dot/underscore spellings, and
// padding a known rule past the normaliser's length cap
// with separators/format characters so it normalised to
// the too-long sentinel and bound nothing.
func review20261226Pack() Pack {
	p := laneMPack()
	p.Exchanges = append([]Exchange{}, p.Exchanges...)
	p.Safety.Methods = append([]string{}, p.Safety.Methods...)
	p.Safety.ScopeHosts = append([]string{}, p.Safety.ScopeHosts...)
	proof := *p.Proof
	p.Proof = &proof
	return p
}

func TestReview20261226RuleDisguisesBind(t *testing.T) {
	for name, rule := range map[string]string{
		"variation-selector":  "access_refused\ufe0f",
		"combining-acute":     "access_refuse\u0301d",
		"grapheme-joiner":     "access_refused\u034f",
		"hyphen-u2010":        "access\u2010refused",
		"minus-u2212":         "access\u2212refused",
		"dot-leader":          "access\u2024refused",
		"low-line":            "access\u2017refused",
		"circled-a":           "\u24d0ccess_refused",
		"parenthesised-a":     "\u249cccess_refused",
		"math-bold-a":         "\U0001d41access_refused",
		"math-sans-a":         "\U0001d5ba" + "ccess_refused",
		"zw-padding-past-cap": "access_refused" + strings.Repeat("\u200b", 200),
		"separator-padding":   "access" + strings.Repeat("_", 200) + "refused",
	} {
		if got := NormalizeRuleName(rule); got != "access_refused" {
			t.Errorf("%s: NormalizeRuleName(%q) = %q, want access_refused", name, rule, got)
		}
		pack := review20261226Pack()
		pack.Oracle.Rule = rule
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: confirmed pack carrying disguised refusal rule validated", name)
		}
	}
	// A disguised private-value rule must still demand
	// its proof section / private_value kind: relabelling
	// the binding canary_marker by spelling the rule
	// with a variation selector must not validate.
	pack := review20261226Pack()
	pack.Oracle.Rule = "owner_private_value_match\ufe0f"
	if res := Validate(pack); res.Valid {
		t.Error("private-value rule disguised with a variation selector validated over a canary_marker proof")
	}
	// An invisible-only rule is no rule at all.
	pack = review20261226Pack()
	pack.Oracle.Rule = "\u200b\ufe0f"
	if res := Validate(pack); res.Valid {
		t.Error("confirmed pack with an invisible-only oracle rule validated")
	}
	// Positive control: the genuine pack still validates.
	if res := Validate(review20261226Pack()); !res.Valid {
		t.Fatalf("genuine pack rejected: %v", res.Problems)
	}
}

// Identities that read as the owner to every reviewer —
// Cyrillic/fullwidth lookalikes, variation-selector or
// grapheme-joiner padding — are the owner identity, so a
// self-replay spelled that way must not confirm. An
// invisible-only identity label names nobody.
func TestReview20261226IdentityDisguises(t *testing.T) {
	for name, accessed := range map[string]string{
		"cyrillic-a":       "\u0430lice",
		"fullwidth-a":      "ａlice",
		"variation-select": "alice\ufe0f",
		"grapheme-joiner":  "alice\u034f",
		"math-bold-a":      "\U0001d41a" + "lice",
	} {
		pack := review20261226Pack()
		pack.Identities.AccessedAs = accessed
		pack.Exchanges[1].Identity = accessed
		pack.Exchanges[2].Identity = accessed
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: owner/accessed-as reading as one identity validated", name)
		}
	}
	pack := review20261226Pack()
	pack.Identities.Owner = "\u200b"
	pack.Exchanges[0].Identity = "\u200b"
	if res := Validate(pack); res.Valid {
		t.Error("invisible-only owner identity validated")
	}
}

// Class claims in disguise: a fullwidth or Cyrillic
// "BFLA" title over an API1 mapping, and a function-level
// OWASP suffix with a zero-width space inside "function",
// mislabel the proven class exactly as the plain
// spellings lane M bound.
func TestReview20261226ClassDisguises(t *testing.T) {
	for name, mutate := range map[string]func(*Pack){
		"fullwidth-bfla-title": func(p *Pack) {
			p.Finding.Title = "ＢＦＬＡ: bob achieved an admin function"
		},
		"cyrillic-bfla-title": func(p *Pack) {
			p.Finding.Title = "\u0412FLA: bob achieved an admin function"
		},
		"owasp-suffix-zw-function": func(p *Pack) {
			p.Finding.Title = "Admin function reached by bob"
			p.Finding.OWASP = "API1:2023 Broken Func\u200btion Level Authorization"
		},
		"owasp-suffix-vs-object": func(p *Pack) {
			p.Finding.Title = "Admin function reached by bob"
			p.Finding.OWASP = "API5:2023 Broken Obj\ufe0fect Level Authorization"
		},
		"invisible-title": func(p *Pack) { p.Finding.Title = "\u200b" },
		"invisible-remediation": func(p *Pack) {
			p.Remediation = "\u200b\ufe0f"
		},
	} {
		pack := review20261226Pack()
		mutate(&pack)
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: class-mislabelled/invisible pack validated", name)
		}
	}
}

// A write method spelled with a zero-width space in both
// the exchanges and safety.methods read as DELETE to a
// reviewer but matched no write-method set, so a
// writes_excluded pack carried a delete. Methods must be
// plain ASCII tokens; a scope/URL host carrying
// invisible format characters is not the host it reads
// as either.
func TestReview20261226MethodAndHostDisguises(t *testing.T) {
	pack := review20261226Pack()
	for i := range pack.Exchanges {
		pack.Exchanges[i].Method = "DE\u200bLETE"
	}
	pack.Safety.Methods = []string{"DE\u200bLETE"}
	if res := Validate(pack); res.Valid {
		t.Error("zero-width DELETE validated under writes_excluded")
	}

	pack = review20261226Pack()
	for i := range pack.Exchanges {
		pack.Exchanges[i].Method = "ＧＥＴ"
	}
	pack.Safety.Methods = []string{"ＧＥＴ"}
	if res := Validate(pack); res.Valid {
		t.Error("fullwidth GET method validated")
	}

	pack = review20261226Pack()
	pack.Safety.ScopeHosts = []string{"lab.example.com\u200b"}
	for i := range pack.Exchanges {
		pack.Exchanges[i].URL = strings.Replace(
			pack.Exchanges[i].URL, "lab.example.com", "lab.example.com\u200b", 1)
	}
	if res := Validate(pack); res.Valid {
		t.Error("scope/URL host with a zero-width space validated")
	}

	// Positive controls: lowercase and custom ASCII
	// methods still validate.
	pack = review20261226Pack()
	for i := range pack.Exchanges {
		pack.Exchanges[i].Method = "get"
	}
	if res := Validate(pack); !res.Valid {
		t.Errorf("lowercase get rejected: %v", res.Problems)
	}
}

// The raw marker in any spelling the redaction side
// masks — zero-width/variation-selector split, fullwidth,
// base64, hex, HTML entity, \u escape — is still the
// secret in the pack. Validate's marker scan only knew
// case and percent-encoding, so every other spelling
// validated inside oracle.detail.
func TestReview20261226MarkerDisguisesInPack(t *testing.T) {
	marker := "b0la-canary-" + strings.Repeat("0123456789abcdef", 2)
	for name, detail := range map[string]string{
		"zw-split":    strings.Replace(marker, "canary", "can\u200bary", 1),
		"vs-split":    strings.Replace(marker, "canary", "can\ufe0fary", 1),
		"fullwidth-b": "ｂ" + marker[1:],
		"base64":      base64.StdEncoding.EncodeToString([]byte(marker)),
		"hex":         hex.EncodeToString([]byte(marker)),
		"html-entity": "&#98;" + marker[1:],
		"u-escape":    `\u0062` + marker[1:],
	} {
		pack := review20261226Pack()
		pack.Oracle.Detail = "saw " + detail
		res := Validate(pack)
		if res.Valid {
			t.Errorf("%s: pack carrying a disguised raw marker validated", name)
		}
		for _, problem := range res.Problems {
			if strings.Contains(problem, detail) {
				t.Errorf("%s: validation problem echoes the marker spelling", name)
			}
		}
	}
	// Positive control: the hash form is the honest
	// spelling and stays valid.
	pack := review20261226Pack()
	pack.Oracle.Detail = "canary-sha256:" + strings.Repeat("a", 64)
	if res := Validate(pack); !res.Valid {
		t.Errorf("hash-form detail rejected: %v", res.Problems)
	}
}

// Credential parameters the URL check did not know:
// bare key/jwt/sig/pass/pin/authcode names, bracketed
// and nested names, matrix parameters in the path, and
// names disguised with format characters or fullwidth
// letters all carried live secrets in a validated pack.
func TestReview20261226CredentialParams(t *testing.T) {
	for name, suffix := range map[string]string{
		"key":            "?key=SUPERSECRETVALUE",
		"jwt":            "?jwt=eyJhbGciOiJIUzI1NiJ9.payload.sig",
		"sig":            "?sig=SUPERSECRETVALUE",
		"pass":           "?pass=SUPERSECRETVALUE",
		"pin":            "?pin=SUPERSECRETVALUE",
		"authcode":       "?authcode=SUPERSECRETVALUE",
		"bracket-token":  "?token[]=SUPERSECRETVALUE",
		"nested-pass":    "?user[password]=SUPERSECRETVALUE",
		"matrix-token":   ";token=SUPERSECRETVALUE",
		"zw-name":        "?tok\u200ben=SUPERSECRETVALUE",
		"fullwidth-name": "?ｔoken=SUPERSECRETVALUE",
	} {
		pack := review20261226Pack()
		pack.Exchanges[1].URL += suffix
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: credential parameter %q validated in an exchange URL", name, suffix)
		}
	}
	// Positive control: an ordinary object reference and
	// a redacted placeholder stay valid.
	pack := review20261226Pack()
	pack.Exchanges[1].URL += "?view=full&token=REDACTED"
	pack.Exchanges[2].URL += "?view=full&token=REDACTED"
	if res := Validate(pack); !res.Valid {
		t.Errorf("ordinary/redacted query rejected: %v", res.Problems)
	}
}

// Parse must not let the same bytes mean different packs
// to different JSON readers: invalid UTF-8 (Go replaces,
// strict readers reject) and unpaired surrogate escapes
// (Go replaces, JS/Python keep the lone surrogate) are
// errors, never silently rewritten.
func TestReview20261226ParseRejectsAmbiguousBytes(t *testing.T) {
	good := []byte(`{"schema_version":2,"tool":{"name":"x","version":"1"},` +
		`"finding":{"title":"t","severity":"high","owasp":"API1:2023","cwe":"CWE-639"},` +
		`"identities":{"owner":"alice","accessed_as":"bob"},` +
		`"canary":{"marker_sha256":"` + strings.Repeat("a", 64) + `"},` +
		`"exchanges":[],"oracle":{"verdict":"confirmed","rule":"canary_marker_match","detail":""},` +
		`"reproduction":{"runs":2,"second_run_confirmed":true},` +
		`"safety":{"scope_hosts":["lab.example.com"],"methods":["GET"],"redirects_followed":false,"writes_excluded":true},` +
		`"redaction":{"attested":true,"fields":["authorization"]},"remediation":"fix"}`)
	if _, err := Parse(good); err != nil {
		t.Fatalf("genuine pack JSON rejected: %v", err)
	}
	badUTF8 := append([]byte{}, good...)
	i := strings.Index(string(badUTF8), `"title":"t"`)
	badUTF8[i+9] = 0xff
	if _, err := Parse(badUTF8); err == nil {
		t.Error("pack JSON with invalid UTF-8 parsed")
	}
	surrogate := []byte(strings.Replace(string(good),
		`"title":"t"`, `"title":"\ud800x"`, 1))
	if _, err := Parse(surrogate); err == nil {
		t.Error("pack JSON with an unpaired surrogate escape parsed")
	}
	paired := []byte(strings.Replace(string(good),
		`"title":"t"`, `"title":"\ud83d\ude00"`, 1))
	if _, err := Parse(paired); err != nil {
		t.Errorf("paired surrogate escape rejected: %v", err)
	}
}
