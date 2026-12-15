package safetypolicy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests for the replay-safety audit: the hazards a
// client cares about must be flagged under spelling/casing
// variation, clean recordings must stay quiet, secret values
// must never be emitted, and output must be deterministic.

func hardeningAssertNoLeak(t *testing.T, entries []Entry, secrets ...string) {
	t.Helper()
	for _, e := range entries {
		surface := e.Verdict + " " + e.Subject + " " + e.Detail() +
			" " + strings.Join(e.Identities, ",") +
			" " + strings.Join(e.Hosts, ",")
		for _, secret := range secrets {
			if secret != "" && strings.Contains(surface, secret) {
				t.Fatalf("secret value leaked into entry %+v", e)
			}
		}
	}
}

func TestHardeningSecretInURLSpellingVariants(t *testing.T) {
	const secret = "hardening-secret-value-001"
	for _, param := range []string{
		"access_token", "access-token", "API_KEY", "api-key",
		"client_secret", "session_id", "Password", "refreshToken",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.test/items?"+param+"="+secret, 200, ""),
		}, []string{"api.test"})
		got := verdicts(entries)[VerdictSecretInURL]
		if len(got) != 1 || got[0].Hits != 1 {
			t.Fatalf("param %q: want one secret_in_url hit, got %+v", param, entries)
		}
		if !strings.Contains(got[0].Subject, "?"+param) {
			t.Fatalf("param %q: subject %q does not name the parameter", param, got[0].Subject)
		}
		hardeningAssertNoLeak(t, entries, secret)
	}
}

func TestHardeningSecretInURLEmptyAndBenignParamsQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items?token=&page=2&sort=name", 200, ""),
		ex("alice", "GET", "https://api.test/search?q=token&filter=secret", 200, ""),
	}, []string{"api.test"})
	if len(entries) != 0 {
		t.Fatalf("empty/benign parameters must stay quiet, got %+v", entries)
	}
}

func TestHardeningSecretInURLAggregatesHitsAndIdentities(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "GET", "https://api.test/items?token=hardening-secret-a", 200, ""),
		ex("alice", "GET", "https://api.test/items?token=hardening-secret-b", 200, ""),
	}, []string{"api.test"})
	got := verdicts(entries)[VerdictSecretInURL]
	if len(got) != 1 || got[0].Hits != 2 {
		t.Fatalf("want one aggregated entry with 2 hits, got %+v", entries)
	}
	if !reflect.DeepEqual(got[0].Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities = %v, want sorted [alice bob]", got[0].Identities)
	}
	hardeningAssertNoLeak(t, entries, "hardening-secret-a", "hardening-secret-b")
}

func TestHardeningCredentialAcrossHostsMixedCarriers(t *testing.T) {
	// The same value travelling in a query parameter on one
	// host and a JSON body field on another is still the same
	// credential crossing hosts.
	const secret = "hardening-shared-credential-002"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items?token="+secret, 200, ""),
		ex("alice", "POST", "https://other.test/hook", 200,
			`{"api_key":"`+secret+`","idempotency_key":"hardening-idem-1"}`),
	}, []string{"api.test", "other.test"})
	got := verdicts(entries)[VerdictCredentialCrossHost]
	if len(got) != 1 || got[0].Hits != 2 {
		t.Fatalf("want one cross-host credential with 2 hits, got %+v", entries)
	}
	if !reflect.DeepEqual(got[0].Hosts, []string{"api.test", "other.test"}) {
		t.Fatalf("hosts = %v, want [api.test other.test]", got[0].Hosts)
	}
	hardeningAssertNoLeak(t, entries, secret)
}

func TestHardeningCredentialHeaderPresenceAcrossHosts(t *testing.T) {
	// Authorization and Cookie presence are tracked
	// independently when each moves to a second host.
	entries := Analyze([]models.Exchange{
		credEx("alice", "https://api.test/a", "authorization", "cookie"),
		credEx("alice", "https://other.test/b", "authorization", "cookie"),
	}, []string{"api.test", "other.test"})
	got := verdicts(entries)[VerdictCredentialHeader]
	if len(got) != 2 {
		t.Fatalf("want authorization and cookie entries, got %+v", entries)
	}
	for _, e := range got {
		if !reflect.DeepEqual(e.Hosts, []string{"api.test", "other.test"}) {
			t.Fatalf("entry %+v hosts wrong", e)
		}
	}
}

func TestHardeningDistinctCredentialsAcrossHostsQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/login", 200,
			`{"token":"hardening-credential-api","idempotency_key":"hardening-idem-2"}`),
		ex("alice", "POST", "https://other.test/login", 200,
			`{"token":"hardening-credential-other","idempotency_key":"hardening-idem-3"}`),
	}, []string{"api.test", "other.test"})
	if len(entries) != 0 {
		t.Fatalf("distinct per-host credentials must stay quiet, got %+v", entries)
	}
}

func TestHardeningSameCredentialSameHostCaseInsensitiveQuiet(t *testing.T) {
	// Host casing must not manufacture a cross-host verdict.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://API.TEST/login", 200,
			`{"token":"hardening-credential-same","idempotency_key":"hardening-idem-4"}`),
		ex("alice", "POST", "https://api.test/login", 200,
			`{"token":"hardening-credential-same","idempotency_key":"hardening-idem-5"}`),
	}, []string{"api.test"})
	if len(entries) != 0 {
		t.Fatalf("same host under different casing must stay quiet, got %+v", entries)
	}
}

func TestHardeningDestructiveWriteVariants(t *testing.T) {
	cases := []struct {
		method string
		url    string
		status int
		body   string
	}{
		{"delete", "https://api.test/items/42", 204, ""},
		{"POST", "https://api.test/accounts/7/transfer-now", 200, `{"amount":1}`},
		{"PUT", "https://api.test/wallet/withdraw", 200, `{"amount":1}`},
		{"PATCH", "https://api.test/keys/revoke", 200, `{}`},
		{"POST", "https://api.test/billing/pay-now", 201, `{"amount":1}`},
		// An idempotency key does not make a destructive
		// write safe to replay.
		{"DELETE", "https://api.test/items/9?idempotency_key=hardening-idem-6", 200, ""},
		{"POST", "https://api.test/items/9/delete", 299, `{"idempotency_key":"hardening-idem-7"}`},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", tc.method, tc.url, tc.status, tc.body),
		}, []string{"api.test"})
		if got := verdicts(entries)[VerdictDestructiveWrite]; len(got) != 1 {
			t.Fatalf("%s %s (%d): want destructive_write_recorded, got %+v",
				tc.method, tc.url, tc.status, entries)
		}
	}
}

func TestHardeningDestructiveWriteBoundaries(t *testing.T) {
	// Only successful writes count, and destructive words
	// must be whole path segments, not substrings.
	entries := Analyze([]models.Exchange{
		ex("alice", "DELETE", "https://api.test/items/1", 199, ""),
		ex("alice", "DELETE", "https://api.test/items/2", 300, ""),
		ex("alice", "DELETE", "https://api.test/items/3", 403, ""),
		ex("alice", "GET", "https://api.test/items/delete", 200, ""),
		ex("alice", "POST", "https://api.test/deleted-items", 201,
			`{"idempotency_key":"hardening-idem-8"}`),
		ex("alice", "POST", "https://api.test/undelete", 201,
			`{"idempotency_key":"hardening-idem-9"}`),
	}, []string{"api.test"})
	if len(entries) != 0 {
		t.Fatalf("boundary cases must stay quiet, got %+v", entries)
	}
}

func TestHardeningCleanRecordingQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		credEx("alice", "https://api.test/items?page=2&sort=name", "authorization"),
		credEx("bob", "https://api.test/items/7", "authorization", "cookie"),
		ex("alice", "POST", "https://api.test/items", 201,
			`{"name":"x","idempotency_key":"hardening-idem-10"}`),
		ex("alice", "PUT", "https://api.test/items/7?idempotency-key=hardening-idem-11", 200,
			`{"name":"y"}`),
		ex("alice", "GET", "https://api.test/go?next=/dashboard", 302, ""),
		ex("alice", "POST", "https://api.test/login", 200,
			`{"token":"hardening-credential-clean","idempotency_key":"hardening-idem-12"}`),
	}, []string{"api.test"})
	if len(entries) != 0 {
		t.Fatalf("clean recording must produce no entries, got %+v", entries)
	}
	if got := Analyze(nil, nil); len(got) != 0 {
		t.Fatalf("empty recording must produce no entries, got %+v", got)
	}
	if cov := CoverageOf(nil); cov != (Coverage{}) {
		t.Fatalf("empty coverage = %+v, want zero", cov)
	}
}

func TestHardeningDeterministicAndInputUnmutated(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "POST", "https://api.test/items", 201, `{"name":"x"}`),
		ex("bob", "GET", "https://api.test/items?token=hardening-secret-det", 200, ""),
		ex("alice", "DELETE", "https://api.test/items/42", 204, ""),
		ex("alice", "POST", "https://other.test/hook", 200,
			`{"api_key":"hardening-secret-det","idempotency_key":"hardening-idem-13"}`),
		credEx("alice", "https://api.test/a", "authorization"),
		credEx("alice", "https://other.test/b", "authorization"),
		ex("alice", "GET", "https://cdn.test/logo.png", 200, ""),
	}
	allowed := []string{"api.test", "other.test"}
	before := make([]models.Exchange, len(exchanges))
	copy(before, exchanges)

	first := Analyze(exchanges, allowed)
	if len(first) == 0 {
		t.Fatal("rich recording must produce entries")
	}
	for i := 0; i < 100; i++ {
		if got := Analyze(exchanges, allowed); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n got %+v\nwant %+v", i, got, first)
		}
	}
	if !reflect.DeepEqual(exchanges, before) {
		t.Fatalf("input mutated:\n got %+v\nwant %+v", exchanges, before)
	}
	for i := 1; i < len(first); i++ {
		if rank(first[i-1].Verdict) > rank(first[i].Verdict) {
			t.Fatalf("entries not loudest-first: %+v", first)
		}
		if rank(first[i-1].Verdict) == rank(first[i].Verdict) &&
			first[i-1].Subject > first[i].Subject {
			t.Fatalf("equal-rank entries not subject-sorted: %+v", first)
		}
	}
	hardeningAssertNoLeak(t, first, "hardening-secret-det")
}
