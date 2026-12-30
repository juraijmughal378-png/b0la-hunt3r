package signedurl

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AK wave5 (2026-12-30): secret leakage. An identity
// label wearing the "{redacted}" prefix was preserved
// verbatim, so a credential glued behind the prefix rode
// into Identities and Detail unredacted. Only the exact
// generated form ({redacted}~ + 8 hex) may pass through.
func TestReview20261230RedactedPrefixIdentityLeak(t *testing.T) {
	secret := strings.Join([]string{"gh" + "p", strings.Repeat("a", 20)}, "_")
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "{redacted}" + secret, Method: "GET", Status: 200,
		URL: "https://cdn.example.test/o?sig=x&expires_in=60",
	}})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want one inventoried signed URL", entries)
	}
	if strings.Contains(strings.Join(entries[0].Identities, ","), secret) ||
		strings.Contains(entries[0].Detail(), secret) {
		t.Errorf("identity leaked secret: identities=%v detail=%s",
			entries[0].Identities, entries[0].Detail())
	}
	// Positive controls: a plain identity still prints, and
	// a genuinely generated redacted label is preserved.
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://cdn.example.test/o?sig=x&expires_in=60",
	}})
	if len(entries) != 1 || len(entries[0].Identities) != 1 ||
		entries[0].Identities[0] != "alice" {
		t.Errorf("plain identity control: %+v", entries)
	}
	if got := cleanIdentity("{redacted}~0123abcd"); got != "{redacted}~0123abcd" {
		t.Errorf("generated redacted label not preserved: %q", got)
	}
}

// Lane AK wave5 (2026-12-30): false signal. A CloudFront
// custom policy with several statements had its window
// computed from the earliest DateGreaterThan of any
// statement to the latest DateLessThan of any other, so
// two one-hour statements a month apart read as a
// month-long capability. Bounds pair within one
// Condition; the longest single-statement window wins.
func TestReview20261230CloudFrontMultiStatementWindow(t *testing.T) {
	policy := base64.StdEncoding.EncodeToString([]byte(
		`{"Statement":[` +
			`{"Resource":"https://d.example.test/a","Condition":{"DateGreaterThan":{"AWS:EpochTime":1700000000},"DateLessThan":{"AWS:EpochTime":1700003600}}},` +
			`{"Resource":"https://d.example.test/b","Condition":{"DateGreaterThan":{"AWS:EpochTime":1702592000},"DateLessThan":{"AWS:EpochTime":1702595600}}}` +
			`]}`))
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://d.example.test/o?Policy=" + policy + "&Signature=x&Key-Pair-Id=K1",
	}})
	if len(entries) != 1 || entries[0].MaxLifetimeSeconds != 3600 ||
		entries[0].Verdict != VerdictShortLived {
		t.Errorf("multi-statement policy: %+v, want short-lived 3600", entries)
	}
	// Positive control: one statement spanning 30 days is
	// still proven long-lived.
	policy = base64.StdEncoding.EncodeToString([]byte(
		`{"Statement":[{"Resource":"https://d.example.test/*","Condition":{"DateGreaterThan":{"AWS:EpochTime":1700000000},"DateLessThan":{"AWS:EpochTime":1702592000}}}]}`))
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://d.example.test/o?Policy=" + policy + "&Signature=x&Key-Pair-Id=K1",
	}})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived ||
		entries[0].MaxLifetimeSeconds != 2592000 {
		t.Errorf("single-statement control: %+v, want long-lived 2592000", entries)
	}
}
