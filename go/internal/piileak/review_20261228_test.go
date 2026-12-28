package piileak

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave J review (2026-12-28): empty/masked container
// honesty, identity pooling, glued compound field names,
// encoded/disguised value shapes, and template leaks.

func TestReview28EmptyMaskedContainerSecretQuiet(t *testing.T) {
	// An empty or masked container carries no secret
	// material, exactly like an empty/masked scalar:
	// quiet inventory, never loud.
	for _, body := range []string{
		`{"password":[]}`, `{"password":{}}`,
		`{"password":[""]}`, `{"password":["********"]}`,
		`{"password":[null]}`, `{"apiKey":{"value":""}}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x", 200, body),
		})
		if verdicts(entries)[VerdictSecretField] {
			t.Fatalf("body %s: empty/masked container went loud: %+v", body, entries)
		}
	}
	// Positive controls: material in a container stays loud.
	for _, body := range []string{
		`{"password":["hunter2secret"]}`,
		`{"password":{"hash":"hunter2secret"}}`,
		`{"password":[123456]}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x", 200, body),
		})
		if !verdicts(entries)[VerdictSecretField] {
			t.Fatalf("body %s: material container lost loud verdict: %+v", body, entries)
		}
	}
}

func TestReview28IdentityPoolingHonesty(t *testing.T) {
	// Distinct secret-shaped labels are distinct
	// identities: pooling them into one placeholder
	// claims one identity where there were two. The
	// values themselves must never print.
	fakeA := "s" + "k-" + strings.Repeat("a", 24)
	fakeB := "s" + "k-" + strings.Repeat("b", 24)
	body := `{"email":"a@example.test"}`
	entries := Analyze([]models.Exchange{
		ex(fakeA, "GET", "https://api.example.test/v1/x", 200, body),
		ex(fakeB, "GET", "https://api.example.test/v1/x", 200, body),
		ex(fakeA, "GET", "https://api.example.test/v1/x", 200, body),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 2 {
		t.Fatalf("distinct secret labels pooled: %+v", entries)
	}
	for _, id := range entries[0].Identities {
		if strings.Contains(id, fakeA) || strings.Contains(id, fakeB) ||
			strings.Contains(id, "k-") {
			t.Fatalf("secret label printed: %v", entries[0].Identities)
		}
	}
	if strings.Contains(entries[0].Detail(), fakeA) {
		t.Fatalf("detail leaked secret label: %s", entries[0].Detail())
	}
	// Distinct over-long labels likewise stay distinct.
	long := strings.Repeat("a", 70)
	entries = Analyze([]models.Exchange{
		ex(long+"x", "GET", "https://api.example.test/v1/x", 200, body),
		ex(long+"y", "GET", "https://api.example.test/v1/x", 200, body),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 2 {
		t.Fatalf("distinct long labels pooled: %+v", entries)
	}
}

func TestReview28GluedCompoundFieldNames(t *testing.T) {
	// A sensitive token glued to a qualifier with no
	// separator or camel hump is still the sensitive
	// field: dbpassword, webhooksecret, useremail.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x", 200,
			`{"dbpassword":"hunter2secret","webhooksecret":"hunter2secret","signingkey":"hunter2secret"}`),
		ex("alice", "GET", "https://api.example.test/v1/y", 200,
			`{"useremail":"a@example.test","bearertoken":"hunter2secret","userrole":"admin"}`),
	})
	if !verdicts(entries)[VerdictSecretField] {
		t.Fatalf("glued secret fields evaded: %+v", entries)
	}
	secretFieldsSeen := 0
	piiSeen := 0
	for _, e := range entries {
		if e.Verdict == VerdictSecretField {
			secretFieldsSeen++
		}
		if e.Verdict == VerdictPIIField {
			piiSeen++
		}
		if strings.Contains(e.Detail(), "hunter2") {
			t.Fatalf("detail leaked value: %s", e.Detail())
		}
	}
	if secretFieldsSeen != 3 || piiSeen != 3 {
		t.Fatalf("glued fields: secret=%d pii=%d entries=%+v", secretFieldsSeen, piiSeen, entries)
	}
	// Positive controls: lookalikes stay quiet.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x", 200,
			`{"secretary":"sam","passwordless":true,"tokenizer":"bpe","microphone":"on","author":"alice"}`),
	})
	if len(entries) != 0 {
		t.Fatalf("lookalike fields flagged: %+v", entries)
	}
}

func TestReview28EncodedAndDisguisedShapes(t *testing.T) {
	// Greek omicron in a field name, a variation
	// selector / tag character inside a value, HTML
	// entities, double percent-encoding, and whole-value
	// base64/hex encodings all carry the same data.
	addr := "alice" + "@" + "example.test"
	bodies := []string{
		"{\"passw\u03bfrd\":\"hunter2secret\"}",
		`{"note":"alice` + "\ufe0f" + `@example.test"}`,
		"{\"note\":\"alice\U000e0040example.test\"}",
		`{"note":"alice&#64;example.test"}`,
		`{"note":"alice%2540example.test"}`,
		`{"note":"` + base64.StdEncoding.EncodeToString([]byte(addr)) + `"}`,
		`{"note":"` + hex.EncodeToString([]byte(addr)) + `"}`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x", 200, body),
		})
		if len(entries) == 0 {
			t.Fatalf("body %s evaded inventory", body)
		}
		for _, e := range entries {
			if strings.Contains(e.Detail(), "alice@") || strings.Contains(e.Detail(), "hunter2") {
				t.Fatalf("body %s: detail leaked value: %s", body, e.Detail())
			}
		}
	}
	// Positive controls: encodings of ordinary text and
	// entity text stay quiet.
	for _, body := range []string{
		`{"note":"` + base64.StdEncoding.EncodeToString([]byte("hello world")) + `"}`,
		`{"note":"fish &amp; chips"}`,
		`{"note":"alice&#64;example"}`,
		`{"note":"` + hex.EncodeToString([]byte("hello")) + `"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x", 200, body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %s: ordinary encoded text flagged: %+v", body, entries)
		}
	}
}

func TestReview28TemplateSegmentLeaks(t *testing.T) {
	// A credential-pair segment and a math-digit ID
	// segment must not print in the template.
	fake := "abcd" + "1234"
	for _, path := range []string{
		"/x/token=" + fake,
		"/x/sessionKey=" + fake,
		"/users/usr_\U0001d7d2\U0001d7cf",
		"/users/\uff14\uff12",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+path, 200,
				`{"email":"a@example.test"}`),
		})
		if len(entries) != 1 {
			t.Fatalf("%s: entries %+v", path, entries)
		}
		tpl := entries[0].Template
		if strings.Contains(tpl, fake) || strings.Contains(tpl, "\U0001d7d2") ||
			strings.Contains(tpl, "\uff14") {
			t.Fatalf("%s: template leaked segment: %s", path, tpl)
		}
	}
	// Positive control: ordinary route words survive.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/password-reset", 200,
			`{"email":"a@example.test"}`),
	})
	if len(entries) != 1 || entries[0].Template != "/password-reset" {
		t.Fatalf("route word folded: %+v", entries)
	}
}
