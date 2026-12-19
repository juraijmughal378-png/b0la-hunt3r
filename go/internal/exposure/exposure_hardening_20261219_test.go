package exposure

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 adversarial hardening: credential field names that
// real APIs actually return must not slip past the sensitive
// matcher, lookalikes must stay quiet, and a secret riding in
// a dynamic JSON key (a map keyed by token / email / SSN) or
// glued into a URL path segment must never land in a finding.

func TestHardening20261219CredentialNamesDetected(t *testing.T) {
	for _, name := range []string{
		// Credential-bearing names beyond the original set.
		"authorization", "Authorization", "authorization_value",
		"credential", "credentials", "userCredential",
		"passphrase", "pass_phrase", "passcode", "pass_code",
		"session_id", "sessionId", "sessionid",
		"access_key", "accessKey", "accesskey",
		"totp", "totp_code", "seed_phrase", "mnemonic",
		// Homoglyph gaps in the fold table: Cyrillic small
		// ka, Ukrainian i, Greek small kappa.
		"to\u043aen", "p\u0456n", "api\u03baey",
		"pa\u0455\u0455word", "pass\u03c9ord",
	} {
		if !IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = false, want true", name)
		}
	}
	// Lookalikes and bare halves stay quiet: whole-token
	// matching, never substrings.
	for _, name := range []string{
		"authority", "authoritative", "credentialed",
		"session", "sessions", "session_count", "access",
		"passage", "totally",
	} {
		if IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = true, want false", name)
		}
	}
}

func TestHardening20261219DynamicKeysDoNotLeak(t *testing.T) {
	// A map keyed by secret/identifier values: the keys are
	// data, not field names, so the finding path must fold
	// them instead of printing them verbatim.
	body := `{
		"id": 1,
		"sessions": {
			"Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789": {"password": "canary-value"},
			"canary.user@example.test": {"password": "canary-value"},
			"987654321": {"password": "canary-value"},
			"987-65-4321": {"password": "canary-value"},
			"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjYW5hcnktc3ViamVjdCJ9.Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789abcd": {"password": "canary-value"}
		}
	}`
	schema := hardeningObjectSchema(map[string]any{
		"id": map[string]any{"type": "integer"},
	})
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/things", 200, body),
	}, hardeningSpec("/api/things", schema))
	if len(report.Findings) == 0 {
		t.Fatal("no findings, want undeclared/sensitive findings for the dynamic keys")
	}
	rendered := fmt.Sprintf("%+v\n%#v", report, report)
	for _, canary := range []string{
		"Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789",
		"canary.user", "canary-value", "987654321",
		"987-65-4321", "eyJzdWIiOiJjYW5hcnktc3ViamVjdCJ9",
	} {
		if strings.Contains(rendered, canary) {
			t.Errorf("report leaks dynamic key %q:\n%s", canary, rendered)
		}
	}
	// The sensitive leaf is still named, under a folded key.
	found := false
	for _, finding := range report.Findings {
		if strings.HasSuffix(finding.FieldPath, ".password") &&
			finding.Kind == "sensitive_field" {
			found = true
			// Five folded keys, one exchange: occurrences
			// count exchanges, not keys.
			if finding.Occurrences != 1 {
				t.Errorf("password finding occurrences = %d, want 1", finding.Occurrences)
			}
		}
	}
	if !found {
		t.Errorf("findings = %+v, want a sensitive_field ending in .password", report.Findings)
	}
}

func TestHardening20261219URLGluedSecretDoesNotLeak(t *testing.T) {
	// A short secret glued to a sensitive name in a path
	// segment (matrix-param / name=value spellings) is not
	// token-shaped enough for the generic URL redactor, but
	// it is still a secret and must not ride into the finding.
	for _, url := range []string{
		"http://127.0.0.1:8888/api/reset/password=canary123",
		"http://127.0.0.1:8888/api/things;jsessionid=canary123",
		"http://127.0.0.1:8888/api/things/token-canary123",
	} {
		report := ScanExchanges([]models.Exchange{
			exchange("alice", "GET", url, 200, `{"password": "x"}`),
		}, nil)
		if len(report.Findings) != 1 {
			t.Fatalf("url %q: findings = %+v, want one", url, report.Findings)
		}
		if strings.Contains(report.Findings[0].URL, "canary123") {
			t.Errorf("url %q: finding URL leaks the glued secret: %q",
				url, report.Findings[0].URL)
		}
	}
	// Ordinary route structure survives redaction.
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET",
			"http://127.0.0.1:8888/identity/api/v2/user/dashboard", 200,
			`{"password": "x"}`),
	}, nil)
	if len(report.Findings) != 1 ||
		report.Findings[0].URL != "http://127.0.0.1:8888/identity/api/v2/user/dashboard" {
		t.Errorf("findings = %+v, want the plain dashboard URL preserved", report.Findings)
	}
}
