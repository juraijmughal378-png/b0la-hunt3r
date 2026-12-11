package safetypolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Detail's redirect and
// destructive-write sentences, bodySecrets' depth cap
// and array walk, externalHost's protocol-relative
// and backslash forms, Analyze's nil-URL and
// empty-query-value guards, and rank's credential
// header and redirect verdicts.
func TestDetailEveryVerdict(t *testing.T) {
	cases := []struct {
		entry Entry
		want  string
	}{
		{Entry{Verdict: VerdictCredentialHeader, Subject: "Authorization", Hosts: []string{"a.test", "b.test"}},
			"credential presence moved to a host it was not first seen on"},
		{Entry{Verdict: VerdictCredentialCrossHost, Hosts: []string{"a.test", "b.test"}},
			"the same secret value was sent to multiple hosts"},
		{Entry{Verdict: VerdictSecretInURL, Subject: "GET /v1/x ?token"},
			"carries a secret in the URL"},
		{Entry{Verdict: VerdictRedirectLeavesScope, Subject: "GET /v1/x", Hosts: []string{"evil.test"}},
			"redirected (3xx) on an external-shaped target"},
		{Entry{Verdict: VerdictDestructiveWrite, Subject: "DELETE /v1/x"},
			"succeeded and is destructive/financial"},
		{Entry{Verdict: VerdictScopeEscape, Subject: "evil.test"},
			"traffic to evil.test is outside the allowed host set"},
		{Entry{Verdict: VerdictUnsafeWrite, Subject: "POST /v1/x"},
			"succeeded with no idempotency key observed"},
	}
	for _, tc := range cases {
		if got := tc.entry.Detail(); !strings.Contains(got, tc.want) {
			t.Errorf("Detail(%s) = %q, want %q", tc.entry.Verdict, got, tc.want)
		}
	}
}

func TestBodySecretsDepthCapAndArrays(t *testing.T) {
	// Nine nested objects: depth 8 stops before the
	// innermost secret field.
	deep := strings.Repeat(`{"a":`, 9) + `{"password": "hunter2-secret"}` + strings.Repeat(`}`, 9)
	if secrets, _ := bodySecrets(deep); len(secrets) != 0 {
		t.Fatalf("over-deep secrets = %v, want none", secrets)
	}
	// Secrets inside array elements are collected.
	secrets, _ := bodySecrets(`{"users": [{"password": "hunter2-secret"}, {"token": "abc-def-ghi"}]}`)
	if len(secrets["password"]) != 1 || len(secrets["token"]) != 1 {
		t.Fatalf("array secrets = %v", secrets)
	}
	// An idempotency key nested in an array is seen.
	if _, idem := bodySecrets(`{"items": [{"idempotency_key": "k-1"}]}`); !idem {
		t.Fatalf("array idempotency key must be seen")
	}
}

func TestExternalHostForms(t *testing.T) {
	if got := externalHost("//evil.example.test/x", "own.example.test"); got != "evil.example.test" {
		t.Fatalf("protocol-relative = %q", got)
	}
	if got := externalHost(`/\\evil.example.test/x`, "own.example.test"); got != "evil.example.test" {
		t.Fatalf("backslash form = %q", got)
	}
	if got := externalHost("https://own.example.test/x", "own.example.test"); got != "" {
		t.Fatalf("own host = %q, want empty", got)
	}
	if got := externalHost("https://other.example.test/x", "own.example.test"); got != "other.example.test" {
		t.Fatalf("other host = %q", got)
	}
}

func TestAnalyzeSkipsUnparseableURLAndEmptyQuery(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "://bad url", Status: 200},
		{IdentityLabel: "alice", Method: "GET", URL: "https://api.example.test/v1/x?token=", Status: 200},
	}, nil)
	if len(entries) != 0 {
		t.Fatalf("entries = %+v, want none", entries)
	}
}

func TestRankEveryVerdict(t *testing.T) {
	order := []string{
		VerdictCredentialCrossHost,
		VerdictCredentialHeader,
		VerdictSecretInURL,
		VerdictRedirectLeavesScope,
		VerdictDestructiveWrite,
		VerdictScopeEscape,
		VerdictUnsafeWrite,
	}
	prev := -1
	for _, v := range order {
		got := rank(v)
		if got <= prev {
			t.Fatalf("rank(%s) = %d, not after %d", v, got, prev)
		}
		prev = got
	}
	if rank("unknown-verdict") != 6 {
		t.Fatalf("unknown rank = %d, want 6", rank("unknown-verdict"))
	}
}
