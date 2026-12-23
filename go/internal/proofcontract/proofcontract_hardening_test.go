package proofcontract

import (
	"strings"
	"testing"
)

// Hardening tests for the offline proof contract.
// Note: Validate can only check the marker hash's form
// (lowercase 64-char hex); it has no reference hash, so a
// same-format hex substitution is undetectable here. The
// tamper cases below are the forms the contract rejects.

func TestHardeningTamperedMarkerHashRejected(t *testing.T) {
	valid := strings.Repeat("a", 64)
	cases := map[string]string{
		"empty":             "",
		"raw marker":        "canary-marker-raw-value",
		"truncated":         valid[:63],
		"extended":          valid + "a",
		"uppercase":         strings.ToUpper(valid),
		"non-hex char":      valid[:63] + "g",
		"prefixed":          "sha256:" + valid,
		"whitespace padded": " " + valid + " ",
		"mixed case flip":   valid[:32] + "A" + valid[33:],
	}
	for name, marker := range cases {
		t.Run(name, func(t *testing.T) {
			pack := validPack()
			pack.Canary.MarkerSHA256 = marker
			problemsContain(t, pack, "canary.marker_sha256 must be a lowercase SHA-256 hex hash")
		})
	}
}

func TestHardeningMissingSecondRunRejected(t *testing.T) {
	cases := map[string]Reproduction{
		"zero runs":                 {Runs: 0, SecondRunConfirmed: false},
		"one run unconfirmed":       {Runs: 1, SecondRunConfirmed: false},
		"one run claimed confirmed": {Runs: 1, SecondRunConfirmed: true},
		"two runs unconfirmed":      {Runs: 2, SecondRunConfirmed: false},
		"many runs unconfirmed":     {Runs: 5, SecondRunConfirmed: false},
	}
	for name, repro := range cases {
		t.Run(name, func(t *testing.T) {
			pack := validPack() // confirmed verdict
			pack.Reproduction = repro
			if repro.Runs < 2 {
				problemsContain(t, pack, "reproduction.runs >= 2")
			}
			if !repro.SecondRunConfirmed {
				problemsContain(t, pack, "second_run_confirmed to be true")
			}
		})
	}
}

func TestHardeningWritesExcludedFalseWithWriteMethod(t *testing.T) {
	// Per contract: writes_excluded=false permits a write
	// method only when that method is in safety.methods.
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		t.Run(method+" allowed when declared", func(t *testing.T) {
			pack := validPack()
			pack.Safety.WritesExcluded = false
			pack.Safety.Methods = []string{"GET", method}
			pack.Exchanges[1].Method = method
			if result := Validate(pack); !result.Valid {
				t.Fatalf("writes_excluded=false + declared %s should be accepted: %v", method, result.Problems)
			}
		})
		t.Run(method+" rejected when not declared", func(t *testing.T) {
			pack := validPack()
			pack.Safety.WritesExcluded = false
			pack.Safety.Methods = []string{"GET"}
			pack.Exchanges[1].Method = method
			problemsContain(t, pack, "is not in safety.methods")
		})
		t.Run(method+" rejected when writes excluded", func(t *testing.T) {
			pack := validPack()
			pack.Safety.WritesExcluded = true
			pack.Safety.Methods = []string{"GET", method}
			pack.Exchanges[1].Method = method
			problemsContain(t, pack, "writes_excluded is true")
		})
	}
}

func TestHardeningUnknownSchemaVersionRejected(t *testing.T) {
	for _, version := range []int{-1, 0, 3, 999} {
		pack := validPack()
		pack.SchemaVersion = version
		problemsContain(t, pack, "schema_version must be 1 or 2")
	}
	// Current version remains accepted.
	pack := validPack()
	pack.SchemaVersion = SchemaVersion
	if result := Validate(pack); !result.Valid {
		t.Fatalf("schema_version %d should be accepted: %v", SchemaVersion, result.Problems)
	}
}

func TestHardeningRedactionAttestationRequired(t *testing.T) {
	t.Run("not attested with fields named", func(t *testing.T) {
		pack := validPack()
		pack.Redaction.Attested = false
		// Fields and per-exchange redacted flags stay set:
		// attestation itself is independently required.
		problemsContain(t, pack, "redaction.attested must be true")
	})
	t.Run("attested but no fields named", func(t *testing.T) {
		pack := validPack()
		pack.Redaction.Fields = nil
		problemsContain(t, pack, "redaction.fields must name the redacted fields")
	})
	t.Run("neither attested nor fields", func(t *testing.T) {
		pack := validPack()
		pack.Redaction = Redaction{Attested: false, Fields: nil}
		problemsContain(t, pack, "redaction.attested must be true")
		problemsContain(t, pack, "redaction.fields must name the redacted fields")
	})
}
