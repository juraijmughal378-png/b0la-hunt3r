package proofcontract

import (
	"os"
	"strings"
	"testing"
)

func validPack() Pack {
	hash := strings.Repeat("a", 64)
	ex := func(role, identity string) Exchange {
		return Exchange{
			Role: role, Identity: identity, Method: "GET",
			URL: "https://api.example.test/items/42", Status: 200,
			RequestSHA256: hash, ResponseSHA256: hash, Redacted: true,
		}
	}
	return Pack{
		SchemaVersion: 1,
		Tool:          Tool{Name: "B0LA-HUNT3R", Version: "0.1.0"},
		Finding:       Finding{Title: "Cross-identity read", Severity: "high", OWASP: "API1:2023", CWE: "CWE-359"},
		Identities:    Identities{Owner: "alice", AccessedAs: "bob"},
		Canary:        Canary{MarkerSHA256: hash},
		Exchanges: []Exchange{
			ex(RoleOwnerBaseline, "alice"),
			ex(RoleAccessed, "bob"),
			ex(RoleReproduction, "bob"),
		},
		Oracle:       Oracle{Verdict: VerdictConfirmed, Rule: "canary hash in accessed response"},
		Reproduction: Reproduction{Runs: 2, SecondRunConfirmed: true},
		Safety: Safety{
			ScopeHosts: []string{"api.example.test"}, Methods: []string{"GET"},
			RedirectsFollowed: false, WritesExcluded: true,
		},
		Redaction:   Redaction{Attested: true, Fields: []string{"authorization", "cookie"}},
		Remediation: "Scope lookups by caller identity.",
	}
}

func problemsContain(t *testing.T, pack Pack, want string) {
	t.Helper()
	result := Validate(pack)
	if result.Valid {
		t.Fatalf("pack unexpectedly valid, want problem containing %q", want)
	}
	for _, p := range result.Problems {
		if strings.Contains(p, want) {
			return
		}
	}
	t.Fatalf("problems %v missing %q", result.Problems, want)
}

func TestValidPackPasses(t *testing.T) {
	if result := Validate(validPack()); !result.Valid {
		t.Fatalf("valid pack rejected: %v", result.Problems)
	}
}

func TestExampleFixtureIsValid(t *testing.T) {
	data, err := os.ReadFile("../../../examples/proof-contract-example.json")
	if err != nil {
		t.Fatal(err)
	}
	pack, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if result := Validate(pack); !result.Valid {
		t.Fatalf("example fixture invalid: %v", result.Problems)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	if _, err := Parse([]byte(`{"schema_version":1,"surprise":true}`)); err == nil {
		t.Fatal("unknown field must be an error")
	}
}

func TestParseRejectsTrailingData(t *testing.T) {
	if _, err := Parse([]byte(`{"schema_version":1} {"schema_version":1}`)); err == nil {
		t.Fatal("trailing data must be an error")
	}
}

func TestWrongSchemaVersion(t *testing.T) {
	// v1 (legacy) and v2 (current) are both supported;
	// anything else is rejected (2026-12-23 schema v2).
	for _, version := range []int{0, 3, 999, -1} {
		pack := validPack()
		pack.SchemaVersion = version
		problemsContain(t, pack, "schema_version must be 1 or 2")
	}
	for _, version := range []int{LegacySchemaVersion, SchemaVersion} {
		pack := validPack()
		pack.SchemaVersion = version
		if result := Validate(pack); !result.Valid {
			t.Fatalf("schema_version %d should be accepted: %v", version, result.Problems)
		}
	}
}

func TestSameIdentityRejected(t *testing.T) {
	pack := validPack()
	pack.Identities.AccessedAs = "alice"
	problemsContain(t, pack, "must differ")
}

func TestRawCanaryMarkerRejected(t *testing.T) {
	pack := validPack()
	pack.Canary.MarkerSHA256 = "canary-marker-raw-value"
	problemsContain(t, pack, "canary.marker_sha256")
}

func TestMissingReproductionExchange(t *testing.T) {
	pack := validPack()
	pack.Exchanges = pack.Exchanges[:2]
	problemsContain(t, pack, "at least one reproduction exchange")
}

func TestExchangeIdentityMismatch(t *testing.T) {
	pack := validPack()
	pack.Exchanges[1].Identity = "alice"
	problemsContain(t, pack, "identity must be \"bob\"")
}

func TestExchangeHostOutsideScope(t *testing.T) {
	pack := validPack()
	pack.Exchanges[1].URL = "https://evil.example.test/items/42"
	problemsContain(t, pack, "outside safety.scope_hosts")
}

func TestWriteWhenWritesExcluded(t *testing.T) {
	pack := validPack()
	pack.Safety.Methods = []string{"GET", "DELETE"}
	pack.Exchanges[1].Method = "DELETE"
	problemsContain(t, pack, "writes_excluded is true")
}

func TestUnredactedExchangeRejected(t *testing.T) {
	pack := validPack()
	pack.Exchanges[0].Redacted = false
	problemsContain(t, pack, "redacted must be true")
}

func TestConfirmedNeedsSecondRun(t *testing.T) {
	pack := validPack()
	pack.Reproduction = Reproduction{Runs: 1, SecondRunConfirmed: false}
	problemsContain(t, pack, "reproduction.runs >= 2")
	problemsContain(t, pack, "second_run_confirmed")
}

func TestRefusedVerdictNeedsNoReproduction(t *testing.T) {
	pack := validPack()
	pack.Oracle.Verdict = VerdictRefused
	pack.Reproduction = Reproduction{Runs: 1, SecondRunConfirmed: false}
	if result := Validate(pack); !result.Valid {
		t.Fatalf("refused pack should be valid: %v", result.Problems)
	}
}

func TestRedirectsFollowedRejected(t *testing.T) {
	pack := validPack()
	pack.Safety.RedirectsFollowed = true
	problemsContain(t, pack, "redirects_followed must be false")
}

func TestMissingRemediationRejected(t *testing.T) {
	pack := validPack()
	pack.Remediation = "  "
	problemsContain(t, pack, "remediation is required")
}

func TestBadSeverityRejected(t *testing.T) {
	pack := validPack()
	pack.Finding.Severity = "severe"
	problemsContain(t, pack, "finding.severity")
}

func TestProblemsAreSorted(t *testing.T) {
	result := Validate(Pack{})
	if result.Valid || len(result.Problems) < 5 {
		t.Fatalf("empty pack must fail with many problems: %+v", result)
	}
	for i := 1; i < len(result.Problems); i++ {
		if result.Problems[i-1] > result.Problems[i] {
			t.Fatalf("problems not sorted: %v", result.Problems)
		}
	}
}
