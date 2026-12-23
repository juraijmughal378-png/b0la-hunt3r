package proofcontract

import (
	"encoding/json"
	"strings"
	"testing"
)

// Schema v2 (2026-12-23, Week 4 oracle audit gaps 3/4 and
// section 2): generated_at, proof binding (private-value
// proof labelled by kind+field, hash only) and the
// write/cleanup record. Legacy v1 packs must keep parsing
// and validating exactly as before.

// legacyV1PackJSON is a pack as emitted before schema v2:
// no generated_at, proof or write keys anywhere.
const legacyV1PackJSON = `{
  "schema_version": 1,
  "tool": {"name": "b0la-hunt3r", "version": "0.1.0"},
  "finding": {"title": "BOLA: bob accessed alice's private object",
    "severity": "high", "owasp": "API1:2023", "cwe": "CWE-639"},
  "identities": {"owner": "alice", "accessed_as": "bob"},
  "canary": {"marker_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "exchanges": [
    {"role": "owner_baseline", "identity": "alice", "method": "GET",
     "url": "https://api.example.test/items/42", "status": 200,
     "request_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
     "response_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
     "redacted": true},
    {"role": "accessed", "identity": "bob", "method": "GET",
     "url": "https://api.example.test/items/42", "status": 200,
     "request_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
     "response_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
     "redacted": true},
    {"role": "reproduction", "identity": "bob", "method": "GET",
     "url": "https://api.example.test/items/42", "status": 200,
     "request_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
     "response_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
     "redacted": true}
  ],
  "oracle": {"verdict": "confirmed", "rule": "canary_marker_match", "detail": "marker present"},
  "reproduction": {"runs": 2, "second_run_confirmed": true},
  "safety": {"scope_hosts": ["api.example.test"], "methods": ["GET"],
    "redirects_followed": false, "writes_excluded": true},
  "redaction": {"attested": true, "fields": ["authorization", "cookie", "canary_marker"]},
  "remediation": "Scope lookups by caller identity."
}`

func TestV2LegacyV1PackStillParsesAndValidates(t *testing.T) {
	pack, err := Parse([]byte(legacyV1PackJSON))
	if err != nil {
		t.Fatalf("legacy v1 pack must still parse: %v", err)
	}
	if result := Validate(pack); !result.Valid {
		t.Fatalf("legacy v1 pack must still validate: %v", result.Problems)
	}
	if pack.GeneratedAt != "" || pack.Proof != nil || pack.Write != nil {
		t.Fatalf("v1 pack gained v2 sections: %+v", pack)
	}
	if pack.ProofValueSHA256() != strings.Repeat("a", 64) {
		t.Fatal("proof binding hash must fall back to the canary slot")
	}
	// Re-marshalling a v1 pack must not invent v2 keys.
	raw, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"generated_at", `"proof"`, `"write"`} {
		if strings.Contains(string(raw), key) {
			t.Fatalf("v1 pack re-marshal invented %s: %s", key, raw)
		}
	}
}

// validV2Pack is a v2 pack carrying every new section:
// private-value proof, write/cleanup record, generated-at,
// and a real reproduction count above the minimum.
func validV2Pack() Pack {
	pack := validPack()
	pack.SchemaVersion = SchemaVersion
	pack.GeneratedAt = "2026-12-23T10:00:00Z"
	pack.Oracle.Rule = "owner_private_value_match"
	pack.Proof = &Proof{
		Kind:        ProofKindPrivateValue,
		Field:       "email",
		ValueSHA256: pack.Canary.MarkerSHA256,
	}
	pack.Reproduction.Runs = 3
	pack.Safety.Methods = []string{"GET", "DELETE"}
	pack.Safety.WritesExcluded = false
	pack.Write = &Write{
		Method:          "DELETE",
		PreStateSHA256:  strings.Repeat("d", 64),
		PostStateSHA256: strings.Repeat("e", 64),
		PreStatus:       200,
		PostStatus:      404,
		CleanupVerified: true,
		CleanupDetail:   "canary object re-planted and owner read verified",
	}
	return pack
}

func TestV2PackWithAllSectionsValidatesAndRoundTrips(t *testing.T) {
	pack := validV2Pack()
	if result := Validate(pack); !result.Valid {
		t.Fatalf("v2 pack rejected: %v", result.Problems)
	}
	raw, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"generated_at":"2026-12-23T10:00:00Z"`,
		`"proof":{"kind":"private_value","field":"email"`,
		`"write":{"method":"DELETE"`,
		`"cleanup_verified":true`,
		`"runs":3`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("v2 JSON missing %s: %s", want, raw)
		}
	}
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if result := Validate(parsed); !result.Valid {
		t.Fatalf("round-tripped v2 pack invalid: %v", result.Problems)
	}
	if parsed.Proof == nil || parsed.Proof.Field != "email" ||
		parsed.Write == nil || !parsed.Write.CleanupVerified ||
		parsed.GeneratedAt != pack.GeneratedAt || parsed.Reproduction.Runs != 3 {
		t.Fatalf("round-trip lost v2 data: %+v", parsed)
	}
	if parsed.ProofValueSHA256() != pack.Canary.MarkerSHA256 {
		t.Fatal("proof binding hash mismatch")
	}
}

// Cleanup recorded-but-unverified must serialise as an
// explicit false, never vanish into "not recorded".
func TestV2CleanupUnverifiedSerialisesExplicitly(t *testing.T) {
	pack := validV2Pack()
	pack.Write.CleanupVerified = false
	if result := Validate(pack); !result.Valid {
		t.Fatalf("unverified cleanup is honest data, not invalid: %v", result.Problems)
	}
	raw, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"cleanup_verified":false`) {
		t.Fatalf("cleanup_verified false must be explicit: %s", raw)
	}
}

// A v1 label on v2 fields is a downgrade tamper: an old
// reader would validate while ignoring proof/write.
func TestV2FieldsUnderV1LabelRejected(t *testing.T) {
	for name, mutate := range map[string]func(*Pack){
		"generated_at": func(p *Pack) { p.GeneratedAt = "2026-12-23T10:00:00Z" },
		"proof":        func(p *Pack) { p.Proof = validV2Pack().Proof },
		"write":        func(p *Pack) { p.Write = validV2Pack().Write },
	} {
		t.Run(name, func(t *testing.T) {
			pack := validV2Pack()
			pack.SchemaVersion = LegacySchemaVersion
			// Keep only the named v2 field so each is
			// caught on its own.
			if name != "generated_at" {
				pack.GeneratedAt = ""
			}
			if name != "proof" {
				pack.Proof = nil
			}
			if name != "write" {
				pack.Write = nil
			}
			mutate(&pack)
			problemsContain(t, pack, "must not carry v2 fields")
		})
	}
}

func TestV2GeneratedAtValidation(t *testing.T) {
	for _, bad := range []string{
		"2026-12-23 10:00:00",       // not RFC 3339
		"2026-12-23T10:00:00+05:00", // not UTC
		"2026-12-23T10:00:00z",      // lowercase z
		"0001-01-01T00:00:00Z",      // zero time
		"not-a-time",
		"2026-13-23T10:00:00Z", // impossible month
	} {
		pack := validV2Pack()
		pack.GeneratedAt = bad
		problemsContain(t, pack, "generated_at must be a UTC RFC 3339")
	}
	for _, good := range []string{
		"2026-12-23T10:00:00Z",
		"2026-12-23T10:00:00.123456789Z",
	} {
		pack := validV2Pack()
		pack.GeneratedAt = good
		if result := Validate(pack); !result.Valid {
			t.Fatalf("generated_at %q rejected: %v", good, result.Problems)
		}
	}
}

func TestV2ProofBindingValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Pack)
		want   string
	}{
		{"unknown kind", func(p *Pack) { p.Proof.Kind = "vibes" }, "proof.kind must be"},
		{"raw value not hash", func(p *Pack) { p.Proof.ValueSHA256 = "alice@example.test" }, "proof.value_sha256 must be"},
		{"hash disagrees with canary slot", func(p *Pack) {
			p.Proof.ValueSHA256 = strings.Repeat("f", 64)
		}, "must equal canary.marker_sha256"},
		{"blank field", func(p *Pack) { p.Proof.Field = " " }, "proof.field must not be blank"},
		{"canary proof carrying field", func(p *Pack) {
			p.Proof.Kind = ProofKindCanaryMarker
			p.Oracle.Rule = "canary_marker_match"
		}, "proof.field must be empty"},
		{"private rule, canary proof", func(p *Pack) {
			p.Proof.Kind = ProofKindCanaryMarker
			p.Proof.Field = ""
		}, "want private_value"},
		{"canary rule, private proof", func(p *Pack) {
			p.Oracle.Rule = "canary_marker_match"
		}, "want canary_marker"},
		{"field implausibly long", func(p *Pack) {
			p.Proof.Field = strings.Repeat("x", 257)
		}, "proof.field is implausibly long"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pack := validV2Pack()
			tc.mutate(&pack)
			problemsContain(t, pack, tc.want)
		})
	}
	// A function-level private-value proof may have no
	// field name to record; the contract allows that
	// (the object-level builder is stricter).
	pack := validV2Pack()
	pack.Proof.Field = ""
	if result := Validate(pack); !result.Valid {
		t.Fatalf("fieldless private_value proof rejected: %v", result.Problems)
	}
	// State-change proof (BFLA) needs no field.
	pack = validV2Pack()
	pack.Proof = &Proof{Kind: ProofKindStateChange, ValueSHA256: pack.Canary.MarkerSHA256}
	pack.Oracle.Rule = "function_state_change"
	if result := Validate(pack); !result.Valid {
		t.Fatalf("state_change proof rejected: %v", result.Problems)
	}
}

func TestV2WriteRecordValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Pack)
		want   string
	}{
		{"read method", func(p *Pack) { p.Write.Method = "GET" }, "write.method must be"},
		{"lowercase method", func(p *Pack) { p.Write.Method = "delete" }, "write.method must be"},
		{"method not in safety", func(p *Pack) { p.Safety.Methods = []string{"GET"} }, "not in safety.methods"},
		{"writes excluded contradiction", func(p *Pack) { p.Safety.WritesExcluded = true }, "writes_excluded is true"},
		{"pre hash raw", func(p *Pack) { p.Write.PreStateSHA256 = "raw-body" }, "write.pre_state_sha256"},
		{"post hash uppercase", func(p *Pack) {
			p.Write.PostStateSHA256 = strings.Repeat("E", 64)
		}, "write.post_state_sha256"},
		{"pre status zero", func(p *Pack) { p.Write.PreStatus = 0 }, "write.pre_status"},
		{"post status absurd", func(p *Pack) { p.Write.PostStatus = 999 }, "write.post_status"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pack := validV2Pack()
			tc.mutate(&pack)
			problemsContain(t, pack, tc.want)
		})
	}
}

// Strict parsing covers the new sections too: unknown,
// duplicate and case-variant keys inside proof/write are
// errors, and a raw canary marker smuggled into the new
// free-text fields is rejected without being echoed.
func TestV2StrictParseAndMarkerScan(t *testing.T) {
	raw, err := json.Marshal(validV2Pack())
	if err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"unknown proof field": strings.Replace(string(raw),
			`"kind":"private_value"`, `"kind":"private_value","value":"raw-secret"`, 1),
		"unknown write field": strings.Replace(string(raw),
			`"method":"DELETE"`, `"method":"DELETE","body":"raw"`, 1),
		"duplicate proof key": strings.Replace(string(raw),
			`"kind":"private_value"`, `"kind":"private_value","kind":"canary_marker"`, 1),
		"case-variant proof key": strings.Replace(string(raw),
			`"proof":`, `"Proof":`, 1),
		"null proof section": strings.Replace(string(raw),
			`"proof":{"kind":"private_value","field":"email","value_sha256":"`+strings.Repeat("a", 64)+`"}`,
			`"proof":null`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(doc)); err == nil {
				t.Fatalf("%s must be a parse error", name)
			}
		})
	}

	marker := "b0la-canary-" + strings.Repeat("0123456789abcdef", 2)
	for name, mutate := range map[string]func(*Pack){
		"proof field":    func(p *Pack) { p.Proof.Field = marker },
		"cleanup detail": func(p *Pack) { p.Write.CleanupDetail = "cleaned " + marker },
		"generated at":   func(p *Pack) { p.GeneratedAt = marker },
	} {
		t.Run("raw marker in "+name, func(t *testing.T) {
			pack := validV2Pack()
			mutate(&pack)
			result := Validate(pack)
			if result.Valid {
				t.Fatal("raw marker in v2 field must be rejected")
			}
			for _, problem := range result.Problems {
				if strings.Contains(problem, marker) {
					t.Fatalf("problem echoes raw marker: %q", problem)
				}
			}
		})
	}
}

func TestV2ReproductionCountSanity(t *testing.T) {
	pack := validV2Pack()
	pack.Reproduction.Runs = 100001
	problemsContain(t, pack, "implausible")
	pack.Reproduction.Runs = 5
	if result := Validate(pack); !result.Valid {
		t.Fatalf("real count above minimum must validate: %v", result.Problems)
	}
}
