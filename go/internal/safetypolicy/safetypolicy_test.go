package safetypolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status, RequestBody: body}
}

func verdicts(entries []Entry) map[string][]Entry {
	out := map[string][]Entry{}
	for _, e := range entries {
		out[e.Verdict] = append(out[e.Verdict], e)
	}
	return out
}

func TestSecretInURLQuery(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items?access_token=supersecretvalue", 200, ""),
	}, nil))
	if len(got[VerdictSecretInURL]) != 1 {
		t.Fatalf("want 1 secret_in_url, got %+v", got)
	}
	if strings.Contains(got[VerdictSecretInURL][0].Detail(), "supersecretvalue") {
		t.Fatal("secret value leaked into detail")
	}
}

func TestSecretInURLUserinfo(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "GET", "https://alice:hunter2pass@api.test/items", 200, ""),
	}, nil))
	if len(got[VerdictSecretInURL]) != 1 {
		t.Fatalf("want userinfo secret_in_url, got %+v", got)
	}
}

func TestCredentialCrossHostFromBody(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/login", 200, `{"api_key":"shared-secret-123"}`),
		ex("alice", "POST", "https://other.test/hook", 200, `{"api_key":"shared-secret-123"}`),
	}, []string{"api.test", "other.test"}))
	entries := got[VerdictCredentialCrossHost]
	if len(entries) != 1 || len(entries[0].Hosts) != 2 {
		t.Fatalf("want cross-host credential, got %+v", got)
	}
	if strings.Contains(entries[0].Subject+entries[0].Detail(), "shared-secret-123") {
		t.Fatal("secret value leaked")
	}
}

func TestSameSecretSameHostIsQuiet(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/login", 200, `{"token":"shared-secret-123"}`),
		ex("bob", "POST", "https://api.test/login", 200, `{"token":"shared-secret-123"}`),
	}, nil))
	if len(got[VerdictCredentialCrossHost]) != 0 {
		t.Fatalf("same host must be quiet, got %+v", got)
	}
}

func TestShortSecretIgnored(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/a", 200, `{"otp":"123"}`),
		ex("alice", "POST", "https://other.test/a", 200, `{"otp":"123"}`),
	}, []string{"api.test", "other.test"}))
	if len(got[VerdictCredentialCrossHost]) != 0 {
		t.Fatalf("short values are not credentials, got %+v", got)
	}
}

func TestRedirectLeavesScope(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/go?next=https://evil.test/x", 302, ""),
		ex("alice", "GET", "https://api.test/go?next=/dashboard", 302, ""),
		ex("alice", "GET", "https://api.test/go?next=//evil.test/y", 200, ""),
	}, nil))
	entries := got[VerdictRedirectLeavesScope]
	if len(entries) != 1 || entries[0].Hosts[0] != "evil.test" {
		t.Fatalf("want one external redirect on 3xx only, got %+v", got)
	}
}

func TestScopeEscapeModalBaseline(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/a", 200, ""),
		ex("alice", "GET", "https://api.test/b", 200, ""),
		ex("alice", "GET", "https://cdn.test/logo.png", 200, ""),
	}, nil))
	if len(got[VerdictScopeEscape]) != 1 || got[VerdictScopeEscape][0].Subject != "cdn.test" {
		t.Fatalf("want cdn scope escape, got %+v", got)
	}
}

func TestScopeEscapeExplicitAllowlist(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/a", 200, ""),
		ex("alice", "GET", "https://cdn.test/logo.png", 200, ""),
	}, []string{"api.test", "cdn.test"}))
	if len(got[VerdictScopeEscape]) != 0 {
		t.Fatalf("allowlisted hosts must be quiet, got %+v", got)
	}
}

func TestDestructiveWriteDelete(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "DELETE", "https://api.test/items/42", 204, ""),
	}, nil))
	if len(got[VerdictDestructiveWrite]) != 1 {
		t.Fatalf("want destructive write, got %+v", got)
	}
	if got[VerdictDestructiveWrite][0].Subject != "DELETE /items/{id}" {
		t.Fatalf("template wrong: %s", got[VerdictDestructiveWrite][0].Subject)
	}
}

func TestDestructiveWritePaymentPath(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/billing/payment", 200, `{"amount":10}`),
	}, nil))
	if len(got[VerdictDestructiveWrite]) != 1 || len(got[VerdictUnsafeWrite]) != 0 {
		t.Fatalf("payment write is destructive class, got %+v", got)
	}
}

func TestUnsafeWriteNoIdempotency(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/items", 201, `{"name":"x"}`),
	}, nil))
	if len(got[VerdictUnsafeWrite]) != 1 {
		t.Fatalf("want unsafe write, got %+v", got)
	}
}

func TestWriteWithIdempotencyKeyIsQuiet(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/items", 201, `{"name":"x","idempotency_key":"abc-123"}`),
		ex("alice", "PUT", "https://api.test/items/1?idempotency-key=def-456", 200, `{"name":"y"}`),
	}, nil))
	if len(got[VerdictUnsafeWrite]) != 0 {
		t.Fatalf("idempotency key must quiet the verdict, got %+v", got)
	}
}

func TestRefusedWriteIsQuiet(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "DELETE", "https://api.test/items/42", 403, ""),
		ex("alice", "POST", "https://api.test/items", 500, `{"name":"x"}`),
	}, nil))
	if len(got[VerdictDestructiveWrite]) != 0 || len(got[VerdictUnsafeWrite]) != 0 {
		t.Fatalf("refused/failed writes are not replay hazards, got %+v", got)
	}
}

func TestCleanTrafficIsQuiet(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items?page=2", 200, ""),
		ex("bob", "GET", "https://api.test/items/7", 200, ""),
	}, nil)
	if len(got) != 0 {
		t.Fatalf("clean traffic must produce no entries, got %+v", got)
	}
}

func TestLoudestFirstOrdering(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/items", 201, `{"name":"x"}`),
		ex("alice", "GET", "https://api.test/x?token=supersecretvalue", 200, ""),
	}, nil)
	if len(got) != 2 || got[0].Verdict != VerdictSecretInURL {
		t.Fatalf("secret_in_url must rank above unsafe write, got %+v", got)
	}
}

func TestNestedBodySecret(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/a", 200, `{"auth":{"client_secret":"nested-secret-9"}}`),
		ex("alice", "POST", "https://other.test/a", 200, `{"auth":{"client_secret":"nested-secret-9"}}`),
	}, []string{"api.test", "other.test"}))
	if len(got[VerdictCredentialCrossHost]) != 1 {
		t.Fatalf("nested secret reuse must be caught, got %+v", got)
	}
}

func credEx(identity, url string, headers ...string) models.Exchange {
	e := ex(identity, "GET", url, 200, "")
	e.RequestHeaders = []models.HeaderRecord{} // capture on
	for _, h := range headers {
		e.RequestHeaders = append(e.RequestHeaders,
			models.HeaderRecord{Name: h, Present: true})
	}
	return e
}

func TestCredentialHeaderCrossHost(t *testing.T) {
	got := verdicts(Analyze([]models.Exchange{
		credEx("alice", "https://api.test/a", "authorization"),
		credEx("alice", "https://api.test/b", "authorization"),
		credEx("alice", "https://other.test/c", "authorization"),
		credEx("alice", "https://other.test/d", "authorization"),
	}, []string{"api.test", "other.test"}))
	entries := got[VerdictCredentialHeader]
	if len(entries) != 1 || entries[0].Hits != 2 ||
		strings.Join(entries[0].Hosts, ",") != "api.test,other.test" {
		t.Fatalf("want one cross-host presence entry, got %+v", got)
	}
	if !strings.Contains(entries[0].Detail(), "cannot prove the same value") {
		t.Fatalf("detail overclaims: %q", entries[0].Detail())
	}
}

func TestCredentialHeaderSameHostAndPerIdentity(t *testing.T) {
	// Same host quiet; bob's first host is his own baseline,
	// not alice's.
	got := verdicts(Analyze([]models.Exchange{
		credEx("alice", "https://api.test/a", "cookie"),
		credEx("alice", "https://api.test/b", "cookie"),
		credEx("bob", "https://other.test/c", "cookie"),
	}, []string{"api.test", "other.test"}))
	if len(got[VerdictCredentialHeader]) != 0 {
		t.Fatalf("same-host / per-identity baseline claimed: %+v", got)
	}
	// Cookie and authorization tracked separately.
	got = verdicts(Analyze([]models.Exchange{
		credEx("alice", "https://api.test/a", "authorization", "cookie"),
		credEx("alice", "https://other.test/b", "cookie"),
	}, []string{"api.test", "other.test"}))
	entries := got[VerdictCredentialHeader]
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Subject, "cookie header") {
		t.Fatalf("want cookie-only entry, got %+v", got)
	}
}

func TestCredentialHeaderUnjudgeableWithoutCapture(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "https://api.test/a", 200, ""),
		ex("alice", "GET", "https://other.test/b", 200, ""),
	}
	got := verdicts(Analyze(exchanges, []string{"api.test", "other.test"}))
	if len(got[VerdictCredentialHeader]) != 0 {
		t.Fatalf("claimed without capture: %+v", got)
	}
	cov := CoverageOf(exchanges)
	if cov.Scanned != 2 || cov.HeaderJudged != 0 || cov.Unjudgeable != 2 {
		t.Fatalf("coverage = %+v", cov)
	}
	cov = CoverageOf([]models.Exchange{
		credEx("alice", "https://api.test/a", "authorization"),
		credEx("alice", "https://api.test/b"),
	})
	if cov.HeaderJudged != 2 || cov.Unjudgeable != 0 {
		t.Fatalf("coverage = %+v", cov)
	}
}
