package piileak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AK second pass (2026-12-28): secret-shaped values
// under generic fields, PII embedded in free text,
// credential field names that evaded, and placeholder /
// masked-with-last4 false positives.

func TestReview28bSecretShapedValuesUnderGenericFields(t *testing.T) {
	// Renaming the field does not rename the data: a
	// provider key, a private-key PEM or a JWT under a
	// generic field is a loud secret shape, exactly as
	// a renamed card/SSN already is.
	providerKey := "s" + "k-proj-" + strings.Repeat("a1", 16)
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." +
		strings.Repeat("aB1-", 8)
	bodies := []string{
		`{"note":"` + providerKey + `"}`,
		`{"note":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}`,
		`{"note":"` + jwt + `"}`,
		`{"note":"key is ` + providerKey + ` ok"}`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x", 200, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictPIIValue ||
			entries[0].Shape != "secret" || !entries[0].Loud {
			t.Fatalf("body %s evaded secret shape: %+v", body, entries)
		}
		if strings.Contains(entries[0].Detail(), providerKey) ||
			strings.Contains(entries[0].Detail(), jwt) {
			t.Fatalf("detail leaked secret value: %s", entries[0].Detail())
		}
	}
	// Positive controls: public material and lookalikes
	// stay quiet.
	for _, body := range []string{
		`{"note":"-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----"}`,
		`{"note":"-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----"}`,
		`{"note":"sk-short"}`,
		`{"note":"hello.world.again"}`,
		`{"note":"version 1.2.3"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x", 200, body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %s flagged as secret: %+v", body, entries)
		}
	}
}

func TestReview28bEmbeddedPIIInFreeText(t *testing.T) {
	// PII does not stop being PII because a sentence
	// surrounds it: an address, Luhn-valid card or
	// issued-range SSN embedded in a generic string
	// inventories like the whole-value shape.
	cases := []struct {
		body  string
		shape string
		loud  bool
	}{
		{`{"note":"reach alice@example.test for details"}`, "email", false},
		{`{"note":"card 4111 1111 1111 1111 on file"}`, "card", true},
		{`{"note":"ssn 123-45-6789 recorded"}`, "ssn", true},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x", 200, tc.body),
		})
		if len(entries) != 1 || entries[0].Shape != tc.shape ||
			entries[0].Loud != tc.loud {
			t.Fatalf("body %s embedded shape evaded: %+v", tc.body, entries)
		}
		if strings.Contains(entries[0].Detail(), "alice@") ||
			strings.Contains(entries[0].Detail(), "4111") ||
			strings.Contains(entries[0].Detail(), "123-45") {
			t.Fatalf("detail leaked embedded value: %s", entries[0].Detail())
		}
	}
	// Positive controls: invalid lookalikes embedded in
	// text stay quiet.
	for _, body := range []string{
		`{"note":"reach alice@example for details"}`,
		`{"note":"card 4111 1111 1111 1112 on file"}`,
		`{"note":"ssn 666-45-6789 recorded"}`,
		`{"note":"order 1234567890123 shipped"}`,
		`{"note":"masked a***@example.test and •••• 1234"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x", 200, body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %s embedded lookalike flagged: %+v", body, entries)
		}
	}
}

func TestReview28bCredentialFieldNameGaps(t *testing.T) {
	// Credential names with no sensitive split part
	// evaded entirely: accessKey/secretAccessKey (the
	// AWS pair), sshKey, connectionString/databaseUrl
	// (credentials embedded by design) and cookie.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x", 200,
			`{"accessKey":"hunter2secret","secretAccessKey":"hunter2secret",`+
				`"sshKey":"hunter2secret","connectionString":"hunter2secret",`+
				`"databaseUrl":"hunter2secret","sessionCookie":"hunter2secret"}`),
	})
	loud := 0
	for _, e := range entries {
		if e.Verdict == VerdictSecretField && e.Loud {
			loud++
		}
		if strings.Contains(e.Detail(), "hunter2") {
			t.Fatalf("detail leaked value: %s", e.Detail())
		}
	}
	if loud != 6 {
		t.Fatalf("credential field gaps: loud=%d entries=%+v", loud, entries)
	}
	// A jwt field is credential inventory (quiet, like
	// accessToken on a login response), not invisible.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x", 200,
			`{"jwt":"hunter2secret"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictPIIField ||
		entries[0].Loud {
		t.Fatalf("jwt field not inventoried quietly: %+v", entries)
	}
	// Positive controls: lookalikes and descriptors stay
	// non-loud.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x", 200,
			`{"keyboard":"us","monkey":"george","accessKeyId":"AKIDEXAMPLE",`+
				`"jwtExpiry":"2026-12-31","cookiePolicy":"strict"}`),
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("lookalike/descriptor went loud: %+v", entries)
		}
	}
}

func TestReview28bPlaceholderAndMaskedLast4Quiet(t *testing.T) {
	// A secret field carrying a placeholder or a
	// mask-with-last4 carries no secret material, like
	// the empty/masked scalars already handled: quiet
	// inventory, never loud.
	for _, body := range []string{
		`{"password":"N/A"}`, `{"password":"unknown"}`,
		`{"password":"-"}`, `{"password":"not set"}`,
		`{"cardNumber":"•••• 1234"}`,
		`{"cardNumber":"**** **** **** 1111"}`,
		`{"password":"＊＊＊＊＊＊＊＊"}`,
		`{"password":["N/A"]}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x", 200, body),
		})
		if verdicts(entries)[VerdictSecretField] {
			t.Fatalf("body %s: placeholder/masked went loud: %+v", body, entries)
		}
	}
	// Positive controls: real material still loud,
	// including placeholder-prefixed values.
	for _, body := range []string{
		`{"password":"hunter2secret"}`,
		`{"password":"unknown123"}`,
		`{"password":"••ab"}`,
		`{"cardNumber":"4111111111111111"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x", 200, body),
		})
		if !verdicts(entries)[VerdictSecretField] {
			t.Fatalf("body %s: material lost loud verdict: %+v", body, entries)
		}
	}
}
