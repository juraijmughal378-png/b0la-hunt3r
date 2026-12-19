package piileak

// Hardening tests (2026-12-15). Failing tests encode the
// documented contract and pin real bugs for the parent to
// fix; they are not adjusted to match current behaviour.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const hardeningURL = "https://api.example.test/v1/users/42"

// Values must never be printed: canaries in secret/PII
// fields, value shapes, nested/array positions, the URL
// query/userinfo, and as a field name must not appear in
// any Entry rendering or Detail.
func TestHardeningValuesNeverPrinted(t *testing.T) {
	canaries := []string{
		"CANARY-SECRET-VALUE-1", "canary-person@example.test",
		"4111111111111111", "123-45-6789", "GB29NWBK60161331926819",
		"+92-300-9998877", "CANARY-QUERY-VALUE", "CANARY-USERINFO",
		"CANARY-FIELD-NAME",
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://user:CANARY-USERINFO@api.example.test/v1/users/42?token=CANARY-QUERY-VALUE",
			200,
			`{"passwordHash":"CANARY-SECRET-VALUE-1",`+
				`"email":"canary-person@example.test",`+
				`"ref":"4111111111111111","note":"123-45-6789",`+
				`"acct":"GB29NWBK60161331926819","contact":"+92-300-9998877",`+
				`"nested":{"apiKey":"CANARY-SECRET-VALUE-1"},`+
				`"list":[{"ssn":"123-45-6789"}],`+
				`"CANARY-FIELD-NAME":"canary-person@example.test"}`),
	})
	if len(entries) == 0 {
		t.Fatal("expected entries")
	}
	for _, e := range entries {
		rendered := fmt.Sprintf("%+v %#v %s", e, e, e.Detail())
		for _, c := range canaries {
			if strings.Contains(rendered, c) {
				t.Errorf("canary %q leaked in entry %+v detail %q", c, e, e.Detail())
			}
		}
	}
}

// Sensitive fields are inventoried by NAME: a boolean
// isAdmin, a numeric salary/internalId, and a null email
// are still the field being serialised. Only string
// values are shape-checked, but field-name detection
// must not depend on the value type.
func TestHardeningSensitiveFieldAnyValueType(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", hardeningURL, 200,
			`{"isAdmin":true,"salary":95000,"internalId":12345,`+
				`"email":null,"passwordHash":123456,"role":2}`),
	})
	fields := map[string]string{}
	for _, e := range entries {
		fields[e.Field] = e.Verdict
	}
	for _, want := range []string{"isAdmin", "salary", "internalId", "email", "role"} {
		if fields[want] != VerdictPIIField {
			t.Errorf("field %q verdict = %q, want %q (entries %+v)", want, fields[want], VerdictPIIField, entries)
		}
	}
	if fields["passwordHash"] != VerdictSecretField {
		t.Errorf("numeric passwordHash verdict = %q, want secret (entries %+v)", fields["passwordHash"], entries)
	}
}

// The package comment says secret/PII names match on
// snake/camel splits: user_password, dbPassword and
// userEmail carry the sensitive token as one split part.
func TestHardeningPrefixedSensitiveFieldNames(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", hardeningURL, 200,
			`{"user_password":"x","dbPassword":"y","userEmail":"a@example.test","owner_phone":"123"}`),
	})
	byField := map[string]string{}
	for _, e := range entries {
		byField[e.Field] = e.Verdict
	}
	if byField["user_password"] != VerdictSecretField || byField["dbPassword"] != VerdictSecretField {
		t.Errorf("prefixed secret fields missed: %+v", entries)
	}
	if byField["userEmail"] != VerdictPIIField || byField["owner_phone"] != VerdictPIIField {
		t.Errorf("prefixed PII fields missed: %+v", entries)
	}
}

// Lookalike names must stay quiet: whole-token matching,
// not substring ("author" contains no sensitive token;
// "passwordless" is a login mode, "tokenizer" a tool).
func TestHardeningLookalikeFieldNamesQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", hardeningURL, 200,
			`{"author":"alice","passwordless":true,"tokenizer":"bpe","secretary":"sam","roles":["a"],"emailsEnabled":true}`),
	})
	// roles/emailsEnabled may or may not inventory; the
	// clear lookalikes must not.
	for _, e := range entries {
		switch e.Field {
		case "author", "passwordless", "tokenizer", "secretary":
			t.Errorf("lookalike field %q flagged as %q", e.Field, e.Verdict)
		}
	}
}

func TestHardeningStatusBoundaries(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   int
	}{
		{0, 0}, {199, 0}, {200, 1}, {201, 1}, {204, 1}, {299, 1},
		{300, 0}, {401, 0}, {404, 0}, {500, 0},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", hardeningURL, tc.status, `{"email":"a@example.test"}`),
		})
		if len(entries) != tc.want {
			t.Errorf("status %d: %d entries, want %d", tc.status, len(entries), tc.want)
		}
	}
}

// Method casing groups together, as in sibling modules.
func TestHardeningMethodCaseGroupsTogether(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "get", hardeningURL, 200, `{"email":"a@example.test"}`),
		ex("bob", "GET", hardeningURL, 200, `{"email":"b@example.test"}`),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("get/GET split: %+v", entries)
	}
}

func TestHardeningDeterministicAndImmutable(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "GET", "https://api.example.test/v1/users/2", 201,
			`{"email":"b@example.test","passwordHash":"x","ref":"4111111111111111"}`),
		ex("alice", "GET", "https://api.example.test/v1/users/1", 200,
			`{"email":"a@example.test","passwordHash":"y"}`),
		ex("alice", "POST", "https://api.example.test/v1/orders/9", 200,
			`{"note":"123-45-6789","contact":"c@example.test"}`),
	}
	snapshot := append([]models.Exchange{}, input...)
	first := Analyze(input)
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", got, first)
	}
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatal("input mutated")
	}
	// Mutating a returned entry must not poison re-runs.
	if len(first) > 0 && len(first[0].Identities) > 0 {
		first[0].Identities[0] = "MUTATED"
		again := Analyze(input)
		for _, e := range again {
			for _, id := range e.Identities {
				if id == "MUTATED" {
					t.Fatal("returned slice aliases internal state")
				}
			}
		}
	}
}

func TestHardeningShapeBoundaries(t *testing.T) {
	cases := []struct {
		value string
		shape string
	}{
		{"a@example.test", "email"},
		{"not-an-email@", ""},
		{"a@b", ""},
		{"123-45-6789", "ssn"},
		{"123456789", ""}, // bare 9 digits: not SSN shape
		{"4111 1111 1111 1111", "card"},
		{"4111-1111-1111-1111", "card"},
		{"4111111111111112", ""}, // Luhn fail
		{"GB29NWBK60161331926819", "iban"},
		{"gb29nwbk60161331926819", "iban"}, // 2026-12-19: lowercase IBAN is the same data; mod-97 still gates
		{"+1-202-555-0147", "phone"},
		{"2025550147", "phone"},
		{"12345", ""},
		{"2026-12-15", ""}, // a date is not a phone number
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", hardeningURL, 200, fmt.Sprintf(`{"ref":%q}`, tc.value)),
		})
		got := ""
		for _, e := range entries {
			if e.Verdict == VerdictPIIValue {
				got = e.Shape
			}
		}
		if got != tc.shape {
			t.Errorf("value %q shape = %q, want %q (entries %+v)", tc.value, got, tc.shape, entries)
		}
	}
}

// Aggregation: identities/statuses sorted and deduped,
// hits count occurrences across exchanges.
func TestHardeningAggregation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "GET", hardeningURL, 201, `{"email":"b@example.test"}`),
		ex("alice", "GET", hardeningURL, 200, `{"email":"a@example.test"}`),
		ex("bob", "GET", hardeningURL, 200, `{"email":"b2@example.test"}`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries %+v", entries)
	}
	e := entries[0]
	if e.Hits != 3 || !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 201}) {
		t.Fatalf("aggregation wrong: %+v", e)
	}
	if e.Template != "/v1/users/{id}" {
		t.Fatalf("template = %q", e.Template)
	}
}

// Opaque/separator ID segments fold via the central
// models rule; the value never reaches the template.
func TestHardeningOpaqueIDTemplate(t *testing.T) {
	for _, seg := range []string{"wallet-abcdef-123", "a1b2c3d4e5", "-123456"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/wallets/"+seg, 200,
				`{"email":"a@example.test"}`),
		})
		if len(entries) != 1 || strings.Contains(entries[0].Template, seg) {
			t.Errorf("segment %q leaked into template: %+v", seg, entries)
		}
	}
}

func TestHardeningEmptyAndMalformed(t *testing.T) {
	for _, body := range []string{"", "  ", "not json", "{", `{"email":}`, "null", "42", `"just a string"`, "[]", "{}"} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", hardeningURL, 200, body)})
		if len(entries) != 0 {
			t.Errorf("body %q: entries %+v, want none", body, entries)
		}
	}
	if out := Analyze(nil); out == nil || len(out) != 0 {
		t.Errorf("nil input = %+v, want non-nil empty", out)
	}
}
