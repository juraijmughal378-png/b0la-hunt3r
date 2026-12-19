package safetypolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Adversarial hardening, 2026-12-19: secret leakage
// (fragment carriers, common sensitive names, numeric and
// array body values, host-spelling injection), write /
// destructive detection (empty idempotency keys, method
// override, destructive vocabulary and encodings), and
// scope (blank allowlist entries, IPv6 loopback spellings,
// empty-identity credential-header aggregation).

func h19Ex(id, method, rawURL string, status int, body string) models.Exchange {
	return models.Exchange{IdentityLabel: id, Method: method,
		URL: rawURL, Status: status, RequestBody: body}
}

func h19Has(out []Entry, verdict string) bool {
	for _, e := range out {
		if e.Verdict == verdict {
			return true
		}
	}
	return false
}

func h19AssertClean(t *testing.T, out []Entry, secrets ...string) {
	t.Helper()
	for _, e := range out {
		surface := e.Verdict + " " + e.Subject + " " + e.Detail() +
			" " + strings.Join(e.Identities, ",") +
			" " + strings.Join(e.Hosts, ",")
		if strings.ContainsAny(surface, "\n\r") {
			t.Fatalf("control character injected into entry %+v", e)
		}
		for _, s := range secrets {
			if s != "" && strings.Contains(surface, s) {
				t.Fatalf("secret value leaked into entry %+v", e)
			}
		}
	}
}

func TestH19SecretParamCommonNames(t *testing.T) {
	const secret = "h19syntheticvalue1"
	for _, param := range []string{
		"auth_token", "api_token", "id_token", "x-api-key",
		"secret_key", "access_key", "csrf_token", "signature",
		"auth", "session", "passphrase", "tokens",
	} {
		out := Analyze([]models.Exchange{
			h19Ex("alice", "GET",
				"https://api.example.test/items?"+param+"="+secret, 200, ""),
		}, []string{"api.example.test"})
		if !h19Has(out, VerdictSecretInURL) {
			t.Fatalf("param %q not flagged: %+v", param, out)
		}
		h19AssertClean(t, out, secret)
	}
	// Benign lookalikes stay quiet.
	out := Analyze([]models.Exchange{
		h19Ex("alice", "GET",
			"https://api.example.test/items?author=alice&tokenize=1&session_count=3", 200, ""),
	}, []string{"api.example.test"})
	if len(out) != 0 {
		t.Fatalf("benign lookalike params flagged: %+v", out)
	}
}

func TestH19SecretInFragment(t *testing.T) {
	const secret = "h19fragmentvalue2"
	for _, rawURL := range []string{
		"https://api.example.test/callback#access_token=" + secret,
		"https://api.example.test/callback#/route?token=" + secret,
	} {
		out := Analyze([]models.Exchange{
			h19Ex("alice", "GET", rawURL, 200, ""),
		}, []string{"api.example.test"})
		if !h19Has(out, VerdictSecretInURL) {
			t.Fatalf("fragment secret not flagged for %s: %+v", rawURL, out)
		}
		h19AssertClean(t, out, secret)
	}
	// The same fragment secret on two hosts is the same
	// credential crossing hosts.
	out := Analyze([]models.Exchange{
		h19Ex("alice", "GET", "https://a.example.test/cb#token="+secret, 200, ""),
		h19Ex("alice", "GET", "https://b.example.test/cb#token="+secret, 200, ""),
	}, []string{"a.example.test", "b.example.test"})
	if !h19Has(out, VerdictCredentialCrossHost) {
		t.Fatalf("fragment secret cross-host missing: %+v", out)
	}
	h19AssertClean(t, out, secret)
	// A plain SPA fragment route is not a secret.
	out = Analyze([]models.Exchange{
		h19Ex("alice", "GET", "https://api.example.test/app#/dashboard", 200, ""),
	}, []string{"api.example.test"})
	if len(out) != 0 {
		t.Fatalf("plain fragment route flagged: %+v", out)
	}
}

func TestH19BodySecretNumericAndArrayForms(t *testing.T) {
	// Numeric OTP/password values and array-wrapped tokens
	// are credentials too; the same value on two hosts must
	// be judged cross-host.
	cases := []struct{ a, b string }{
		{`{"otp":918273}`, `{"otp":918273}`},
		{`{"token":["h19arrayvalue3"]}`, `{"token":["h19arrayvalue3"]}`},
		{`{"api_keys":["h19arrayvalue4"]}`, `{"api_keys":["h19arrayvalue4"]}`},
	}
	for _, c := range cases {
		out := Analyze([]models.Exchange{
			h19Ex("alice", "POST", "https://a.example.test/login", 200, c.a),
			h19Ex("alice", "POST", "https://b.example.test/login", 200, c.b),
		}, []string{"a.example.test", "b.example.test"})
		if !h19Has(out, VerdictCredentialCrossHost) {
			t.Fatalf("body %s cross-host missing: %+v", c.a, out)
		}
		h19AssertClean(t, out, "918273", "h19arrayvalue3", "h19arrayvalue4")
	}
	// Distinct numeric values stay quiet (idempotency keys
	// supplied so only the credential verdict could fire).
	out := Analyze([]models.Exchange{
		h19Ex("alice", "POST", "https://a.example.test/login", 200,
			`{"otp":918273,"idempotency_key":"h19idem-a"}`),
		h19Ex("alice", "POST", "https://b.example.test/login", 200,
			`{"otp":918274,"idempotency_key":"h19idem-b"}`),
	}, []string{"a.example.test", "b.example.test"})
	if h19Has(out, VerdictCredentialCrossHost) {
		t.Fatalf("distinct numeric secrets flagged cross-host: %+v", out)
	}
}

func TestH19EmptyIdempotencyKeyDoesNotSuppress(t *testing.T) {
	cases := []models.Exchange{
		h19Ex("alice", "POST",
			"https://api.example.test/orders?idempotency_key=", 200, ""),
		h19Ex("alice", "POST",
			"https://api.example.test/orders?idempotency_key=+", 200, ""),
		h19Ex("alice", "POST", "https://api.example.test/orders", 200,
			`{"idempotency_key":""}`),
		h19Ex("alice", "POST", "https://api.example.test/orders", 200,
			`{"idempotency_key":"   "}`),
		h19Ex("alice", "POST", "https://api.example.test/orders", 200,
			"idempotency_key=&item=1"),
	}
	for _, ex := range cases {
		out := Analyze([]models.Exchange{ex}, []string{"api.example.test"})
		if !h19Has(out, VerdictUnsafeWrite) {
			t.Fatalf("empty idempotency key suppressed unsafe write: %+v -> %+v", ex, out)
		}
	}
	// A real key still suppresses.
	out := Analyze([]models.Exchange{
		h19Ex("alice", "POST",
			"https://api.example.test/orders?idempotency_key=h19realkey", 200, ""),
	}, []string{"api.example.test"})
	if h19Has(out, VerdictUnsafeWrite) {
		t.Fatalf("real idempotency key ignored: %+v", out)
	}
}

func TestH19MethodOverrideDestructive(t *testing.T) {
	cases := []models.Exchange{
		h19Ex("alice", "POST",
			"https://api.example.test/items/1?_method=DELETE", 200, ""),
		h19Ex("alice", "POST", "https://api.example.test/items/1", 200,
			"_method=DELETE"),
		h19Ex("alice", "POST", "https://api.example.test/items/1", 200,
			`{"_method":"delete"}`),
		h19Ex("alice", "POST", "https://api.example.test/items/1", 200,
			`{"method_override":"DELETE"}`),
	}
	for _, ex := range cases {
		out := Analyze([]models.Exchange{ex}, []string{"api.example.test"})
		if !h19Has(out, VerdictDestructiveWrite) {
			t.Fatalf("method-override delete not destructive: %+v -> %+v", ex, out)
		}
	}
	// A benign override is not destructive.
	out := Analyze([]models.Exchange{
		h19Ex("alice", "POST",
			"https://api.example.test/items/1?_method=PUT&idempotency_key=h19k", 200, ""),
	}, []string{"api.example.test"})
	if h19Has(out, VerdictDestructiveWrite) {
		t.Fatalf("PUT override flagged destructive: %+v", out)
	}
}

func TestH19DestructiveVocabularyAndEncodings(t *testing.T) {
	for _, path := range []string{
		"/account/deactivate", "/billing/charge", "/cart/checkout",
		"/items/1/deletion", "/items/1/removal", "/data/erase",
		"/wallet/payout", "/shop/purchase",
		"/items/action:delete", "/items/%2564elete",
		"/items/delete%00.json",
	} {
		out := Analyze([]models.Exchange{
			h19Ex("alice", "POST", "https://api.example.test"+path, 200, ""),
		}, []string{"api.example.test"})
		if !h19Has(out, VerdictDestructiveWrite) {
			t.Fatalf("path %s not destructive: %+v", path, out)
		}
		h19AssertClean(t, out)
	}
	// Ordinary writes to lookalike routes are unsafe-write
	// at most, never destructive.
	for _, path := range []string{"/items/undestroyable", "/cart/checklist"} {
		out := Analyze([]models.Exchange{
			h19Ex("alice", "POST", "https://api.example.test"+path, 200, ""),
		}, []string{"api.example.test"})
		if h19Has(out, VerdictDestructiveWrite) {
			t.Fatalf("path %s wrongly destructive: %+v", path, out)
		}
	}
}

func TestH19ScopeBlankAllowlistAndPathForm(t *testing.T) {
	// Blank allowlist entries must not disable the modal
	// baseline: one host is the baseline, the other escapes.
	out := Analyze([]models.Exchange{
		h19Ex("alice", "GET", "https://api.example.test/a", 200, ""),
		h19Ex("alice", "GET", "https://api.example.test/b", 200, ""),
		h19Ex("alice", "GET", "https://other.example.test/c", 200, ""),
	}, []string{"", "  "})
	got := verdicts(out)[VerdictScopeEscape]
	if len(got) != 1 || got[0].Subject != "other.example.test" {
		t.Fatalf("blank allowlist broke modal baseline: %+v", out)
	}
	// An allowlist entry carrying a path still names its host.
	out = Analyze([]models.Exchange{
		h19Ex("alice", "GET", "https://api.example.test/a", 200, ""),
	}, []string{"api.example.test/admin"})
	if h19Has(out, VerdictScopeEscape) {
		t.Fatalf("allowlist path form not honoured: %+v", out)
	}
}

func TestH19ScopeIPv6LoopbackSpellings(t *testing.T) {
	const secret = "h19loopbackvalue5"
	for _, other := range []string{
		"https://[0:0:0:0:0:0:0:1]/x?token=" + secret,
		"https://[::ffff:7f00:1]/x?token=" + secret,
		"https://[::ffff:127.0.0.2]/x?token=" + secret,
	} {
		out := Analyze([]models.Exchange{
			h19Ex("alice", "GET", "https://localhost/x?token="+secret, 200, ""),
			h19Ex("alice", "GET", other, 200, ""),
		}, nil)
		if h19Has(out, VerdictCredentialCrossHost) ||
			h19Has(out, VerdictScopeEscape) {
			t.Fatalf("loopback spelling %s fabricated a verdict: %+v", other, out)
		}
		h19AssertClean(t, out, secret)
	}
	// Expanded and compressed spellings of one IPv6 host
	// are one host for scope.
	out := Analyze([]models.Exchange{
		h19Ex("alice", "GET", "https://[0:0:0:0:0:0:0:2]/a", 200, ""),
	}, []string{"[::2]"})
	if h19Has(out, VerdictScopeEscape) {
		t.Fatalf("IPv6 spelling mismatch flagged as escape: %+v", out)
	}
}

func TestH19EmptyIdentityHeaderNotAggregated(t *testing.T) {
	// Unknown (empty) identities cannot prove the same
	// identity's credential header moved hosts.
	mk := func(rawURL string) models.Exchange {
		e := h19Ex("  ", "GET", rawURL, 200, "")
		e.RequestHeaders = []models.HeaderRecord{
			{Name: "Authorization", Present: true}}
		return e
	}
	out := Analyze([]models.Exchange{
		mk("https://a.example.test/x"),
		mk("https://b.example.test/y"),
	}, []string{"a.example.test", "b.example.test"})
	if h19Has(out, VerdictCredentialHeader) {
		t.Fatalf("empty identities aggregated into a header verdict: %+v", out)
	}
}

func TestH19RedirectHostEncodingNoInjection(t *testing.T) {
	for _, next := range []string{
		"//evil%250aFAKE.example/x",
		"//evil%252fFAKE.example/x",
		"//evil%20FAKE.example/x",
	} {
		out := Analyze([]models.Exchange{
			h19Ex("alice", "GET",
				"https://api.example.test/login?next="+next, 302, ""),
		}, []string{"api.example.test"})
		h19AssertClean(t, out)
		for _, e := range out {
			for _, h := range e.Hosts {
				if strings.ContainsAny(h, " \t/\\") {
					t.Fatalf("next=%s produced malformed host %q", next, h)
				}
			}
		}
	}
}
