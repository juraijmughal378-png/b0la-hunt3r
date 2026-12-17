package piileak

// Hardening wave 48 (2026-12-17). Adversarial probing:
// obfuscated spellings, invalid-checksum/range lookalikes,
// container-valued sensitive fields, node-cap bypass on
// flat bodies, and PII/injection via field names, identity
// labels, methods and URL segments. Values are distinctive
// fakes; none may appear in any Entry field or Detail.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const wave48URL = "https://api.example.test/v1/users/42"

// Obfuscated field spellings and value spellings are the
// same data wearing a costume: padding, fullwidth letters,
// zero-width joiners, percent-encoding, space/colon/slash
// separators and digit/plural suffixes on field names;
// percent/fullwidth/padded emails, spaced IBANs, dotted
// phones/cards and space-separated SSNs as values.
func TestWave48ObfuscatedSpellings(t *testing.T) {
	fields := []struct{ field, verdict string }{
		{" password ", VerdictSecretField},
		{"ｐａｓｓｗｏｒｄ", VerdictSecretField},       // fullwidth
		{"pass\u200bword", VerdictSecretField}, // zero-width space
		{"pass%77ord", VerdictSecretField},     // percent-encoded w
		{"api key", VerdictSecretField},
		{"api:key", VerdictSecretField},
		{"user/password", VerdictSecretField},
		{"password2", VerdictSecretField},
		{"apiKeys", VerdictSecretField},
		{"emails", VerdictPIIField},
		{"phone1", VerdictPIIField},
	}
	for _, tc := range fields {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", wave48URL, 200, fmt.Sprintf(`{%q:"x"}`, tc.field)),
		})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict {
			t.Errorf("field %q: entries %+v, want one %s", tc.field, entries, tc.verdict)
		}
	}
	values := []struct{ value, shape string }{
		{"alice%40example.test", "email"},
		{"alice＠example.test", "email"}, // fullwidth @
		{"  alice@example.test  ", "email"},
		{"GB29 NWBK 6016 1331 9268 19", "iban"}, // printed IBAN grouping
		{"202.555.0147", "phone"},
		{"4111.1111.1111.1111", "card"},
		{"123 45 6789", "ssn"},
	}
	for _, tc := range values {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", wave48URL, 200, fmt.Sprintf(`{"ref":%q}`, tc.value)),
		})
		if len(entries) != 1 || entries[0].Shape != tc.shape {
			t.Errorf("value %q: entries %+v, want shape %s", tc.value, entries, tc.shape)
		}
	}
}

// Lookalikes with invalid checksums/ranges must stay
// quiet, and metadata fields about a secret (when it
// changed, whether one exists) are not the secret itself
// and must not be loud.
func TestWave48LookalikesQuiet(t *testing.T) {
	quiet := []string{
		"GB29NWBK60161331926818", // IBAN mod-97 fails
		"GB00NWBK60161331926819", // IBAN check digits wrong
		"000-45-6789",            // SSN area 000 never issued
		"666-45-6789",            // SSN area 666 never issued
		"900-45-6789",            // SSN area 900+ is ITIN range
		"123-00-6789",            // SSN group 00 never issued
		"123-45-0000",            // SSN serial 0000 never issued
		"0000000000000000",       // placeholder card, Luhn-trivial
		"a..b@example.test",      // consecutive dots in local part
		".alice@example.test",    // leading dot in local part
		"alice@-example.test",    // domain label starts with hyphen
		"alice@example..test",    // empty domain label
	}
	for _, v := range quiet {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", wave48URL, 200, fmt.Sprintf(`{"ref":%q}`, v)),
		})
		if len(entries) != 0 {
			t.Errorf("lookalike %q flagged: %+v", v, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", wave48URL, 200,
			`{"passwordChangedAt":"2026-12-01","hasPassword":true,`+
				`"secretQuestion":"first pet","passwordLess":true,`+
				`"emailVerified":true,"tokenCount":3,"phoneVerifiedAt":"2026-12-01"}`),
	})
	for _, e := range entries {
		if e.Loud {
			t.Errorf("metadata field %q flagged loud (%s)", e.Field, e.Verdict)
		}
		switch e.Field {
		case "emailVerified", "tokenCount", "phoneVerifiedAt":
			t.Errorf("metadata field %q inventoried as %s", e.Field, e.Verdict)
		}
	}
}

// A sensitive field whose value is a container is still
// serialised: {"password":{"hash":...}} must not vanish
// because the walker recursed into the inner keys, and
// nested arrays must not strip the field name. Duplicate
// JSON keys are one field, not two hits.
func TestWave48SensitiveContainers(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", wave48URL, 200,
			`{"password":{"hash":"x","salt":"y"},"apiKey":{"value":"z"},`+
				`"role":{"name":"admin"},"token":[{"value":"t"}],`+
				`"email":[["a@example.test"]]}`),
	})
	byField := map[string]string{}
	for _, e := range entries {
		byField[e.Field] = e.Verdict
	}
	if byField["password"] != VerdictSecretField || byField["apiKey"] != VerdictSecretField {
		t.Errorf("container secret fields missed: %+v", entries)
	}
	if byField["role"] != VerdictPIIField || byField["token"] != VerdictPIIField ||
		byField["email"] != VerdictPIIField {
		t.Errorf("container PII fields missed: %+v", entries)
	}
	dup := Analyze([]models.Exchange{
		ex("alice", "GET", wave48URL, 200,
			`{"email":"a@example.test","email":"b@example.test"}`),
	})
	if len(dup) != 1 || dup[0].Hits != 1 {
		t.Errorf("duplicate keys counted twice: %+v", dup)
	}
}

// PII must never ride out in a field name, identity label,
// method or template, and none of them may inject extra
// lines or fake identities into Detail. Padding/case
// variants of method and identity aggregate together.
func TestWave48NoLeakOrInjection(t *testing.T) {
	canaries := []string{
		"canary-person@example.test", "4111111111111111",
		"123-45-6789", "CANARY-INJECTED-LINE",
	}
	entries := Analyze([]models.Exchange{
		ex(" alice ", " get\n", wave48URL, 200,
			`{"canary-person@example.test_email":"x",`+
				`"password_4111111111111111":"y",`+
				`"ssn_123-45-6789":"z","email_\nCANARY-INJECTED-LINE":"w"}`),
		ex("alice", "GET", wave48URL, 200, `{"email":"a@example.test"}`),
		ex("canary-person@example.test", "GET\nCANARY-INJECTED-LINE",
			"https://api.example.test/v1/users/canary-person@example.test", 200,
			`{"email":"b@example.test"}`),
	})
	if len(entries) == 0 {
		t.Fatal("expected entries")
	}
	for _, e := range entries {
		rendered := fmt.Sprintf("%+v %s", e, e.Detail())
		for _, c := range canaries {
			if strings.Contains(rendered, c) {
				t.Errorf("canary %q leaked in %+v detail %q", c, e, e.Detail())
			}
		}
		if strings.ContainsAny(e.Detail(), "\n\r") || strings.ContainsAny(e.Method, "\n\r") ||
			strings.ContainsAny(e.Template, "\n\r") || strings.ContainsAny(e.Field, "\n\r") {
			t.Errorf("control character survived: %+v detail %q", e, e.Detail())
		}
		for _, id := range e.Identities {
			if strings.ContainsAny(id, "\n\r,;@") {
				t.Errorf("identity %q not sanitised", id)
			}
		}
	}
	// " alice "/" get\n" and "alice"/"GET" are one entry.
	agg := Analyze([]models.Exchange{
		ex(" alice ", " get\n", wave48URL, 200, `{"email":"a@example.test"}`),
		ex("alice", "GET", wave48URL, 200, `{"email":"b@example.test"}`),
	})
	if len(agg) != 1 || agg[0].Method != "GET" || agg[0].Hits != 2 ||
		!reflect.DeepEqual(agg[0].Identities, []string{"alice"}) {
		t.Errorf("padded method/identity did not aggregate: %+v", agg)
	}
}

// The node cap must bound flat bodies too (a 10k-key
// object or a 10k-element named array must not walk
// past the cap), huge values must not flag or hang, and
// reversed input must give identical output.
func TestWave48CapsHugeAndDeterminism(t *testing.T) {
	var flat strings.Builder
	flat.WriteString("{")
	for i := 0; i < maxWalkNodes+50; i++ {
		fmt.Fprintf(&flat, `"f%d":"x",`, i)
	}
	flat.WriteString(`"email":"a@example.test"}`)
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", wave48URL, 200, flat.String()),
	}); len(entries) != 0 {
		t.Errorf("flat body walked past node cap: %+v", entries)
	}
	var arr strings.Builder
	arr.WriteString(`{"contacts":[`)
	for i := 0; i < maxWalkNodes+50; i++ {
		arr.WriteString(`"x",`)
	}
	arr.WriteString(`"a@example.test"]}`)
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", wave48URL, 200, arr.String()),
	}); len(entries) != 0 {
		t.Errorf("named array walked past node cap: %+v", entries)
	}
	huge := strings.Repeat("4", 200000)
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", wave48URL, 200, fmt.Sprintf(`{"ref":%q}`, huge)),
	}); len(entries) != 0 {
		t.Errorf("huge digit string flagged: %+v", entries)
	}
	input := []models.Exchange{
		ex("bob", "post", "https://api.example.test/v1/orders/9", 201,
			`{"ref":"GB29 NWBK 6016 1331 9268 19","password2":"x"}`),
		ex("alice", "GET", wave48URL, 200,
			`{"emails":["a@example.test"],"note":"123 45 6789"}`),
	}
	first := Analyze(input)
	reversed := []models.Exchange{input[1], input[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Errorf("reversed input differs:\n%+v\n%+v", got, first)
	}
}
