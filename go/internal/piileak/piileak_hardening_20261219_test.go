package piileak

// Hardening 2026-12-19. Adversarial probing: sensitive
// names sibling modules gained today (passphrase, totp,
// mnemonic, session id, reset token), homoglyph/format
// spellings, glued-secret leakage via field name, identity
// and method, lowercase/hyphen IBAN and slash-grouped or
// numeric card values, and identity aggregation. Values
// are distinctive fakes; none may appear in any Entry
// field or Detail.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const h19URL = "https://api.example.test/v1/users/42"

// Credential fields the exposure/fieldvis inventories
// already treat as sensitive must not sail through here:
// a serialised passphrase, TOTP seed, mnemonic, session
// id, OTP, PIN code, credential, authorization value or
// password-reset token is a secret in the response.
// Metadata about them (hint/enabled/count) stays quiet,
// and lookalikes (authority, session count, seed count)
// stay unflagged.
func TestH19SensitiveNameGaps(t *testing.T) {
	secret := []string{
		"passphrase", "passCode", "totp", "mnemonic",
		"seedPhrase", "sessionId", "otp", "pinCode",
		"credential", "authorization", "passwordResetToken",
		"resetToken",
	}
	for _, field := range secret {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", h19URL, 200, fmt.Sprintf(`{%q:"x"}`, field)),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictSecretField || !entries[0].Loud {
			t.Errorf("field %q: entries %+v, want one loud %s", field, entries, VerdictSecretField)
		}
	}
	quiet := []string{
		"authority", "sessionCount", "seedCount",
		"passphraseHint", "totpEnabled", "credentialCount",
	}
	for _, field := range quiet {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", h19URL, 200, fmt.Sprintf(`{%q:"x"}`, field)),
		})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("lookalike/metadata field %q flagged loud: %+v", field, e)
			}
		}
	}
}

// Homoglyph and format-character spellings are the same
// field name wearing a costume: Cyrillic/Greek lookalikes
// and bidi/word-joiner characters inside "password" must
// not hide it, and format characters must not ride into
// identity labels or templates.
func TestH19HomoglyphAndFormatSpellings(t *testing.T) {
	fields := []string{
		"p\u0430ssword",      // Cyrillic a
		"passw\u043erd",      // Cyrillic o
		"pa\u0455\u0455word", // Macedonian s
		"t\u043eken",         // Cyrillic o in token
		"pass\u202eword",     // bidi override
		"pass\u2060word",     // word joiner
		"pass\u061cword",     // Arabic letter mark
	}
	for _, field := range fields {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", h19URL, 200, fmt.Sprintf(`{%q:"x"}`, field)),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictSecretField &&
			entries[0].Verdict != VerdictPIIField {
			t.Errorf("field %q: entries %+v, want one sensitive-field entry", field, entries)
		}
		for _, e := range entries {
			if strings.ContainsAny(e.Field+e.Detail(), "\u202e\u2060\u061c") {
				t.Errorf("format character survived in %+v detail %q", e, e.Detail())
			}
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice\u202e", "GET",
			"https://api.example.test/v1/pro\u202ejects/42", 200,
			`{"email":"a@example.test"}`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries %+v, want one", entries)
	}
	e := entries[0]
	if strings.ContainsAny(e.Template+e.Detail()+strings.Join(e.Identities, ""),
		"\u202e\u2060\u061c") {
		t.Errorf("format character survived: %+v detail %q", e, e.Detail())
	}
}

// A secret glued to a field name, identity label or
// method is still a secret: it must never be printed,
// however schema-shaped the carrier looks. Hand-built
// entries get the same treatment in Detail.
func TestH19GluedSecretNeverPrinted(t *testing.T) {
	canaries := []string{
		"canarysecretvalue", "sk-live-canarysecret",
		"ghp_canarysecretvalue",
	}
	entries := Analyze([]models.Exchange{
		ex("alice sk-live-canarysecret", "sk-live-canarysecret", h19URL, 200,
			`{"password_canarysecretvalue":"x",`+
				`"email_ghp_canarysecretvalue":"y"}`),
		ex("ghp_canarysecretvalue", "GET", h19URL, 200,
			`{"email":"a@example.test"}`),
	})
	if len(entries) == 0 {
		t.Fatal("expected entries")
	}
	for _, e := range entries {
		rendered := fmt.Sprintf("%+v %s", e, e.Detail())
		for _, c := range canaries {
			if strings.Contains(rendered, c) ||
				strings.Contains(strings.ToLower(rendered), c) {
				t.Errorf("canary %q leaked in %+v detail %q", c, e, e.Detail())
			}
		}
	}
	hand := Entry{
		Template: "/x", Method: "GET", Verdict: VerdictSecretField,
		Field: "password_canarysecretvalue", Hits: 1,
		Identities: []string{"alice sk-live-canarysecret"},
		Statuses:   []int{200},
	}
	for _, c := range canaries {
		if strings.Contains(hand.Detail(), c) {
			t.Errorf("canary %q leaked in hand-built Detail %q", c, hand.Detail())
		}
	}
	// Ordinary schema names and labels stay readable.
	plain := Analyze([]models.Exchange{
		ex("alice", "GET", h19URL, 200, `{"user_password":"x"}`),
	})
	if len(plain) != 1 || plain[0].Field != "user_password" ||
		plain[0].Method != "GET" ||
		!reflect.DeepEqual(plain[0].Identities, []string{"alice"}) {
		t.Errorf("plain entry mangled: %+v", plain)
	}
}

// The same data in other spellings: lowercase and
// hyphen-grouped IBANs, slash-grouped cards, and a card
// serialised as a JSON number under a generic field are
// still loud shapes. Invalid-checksum twins stay quiet.
func TestH19ValueShapeSpellings(t *testing.T) {
	loud := []struct{ body, shape string }{
		{`{"ref":"gb29nwbk60161331926819"}`, "iban"},
		{`{"ref":"GB29-NWBK-6016-1331-9268-19"}`, "iban"},
		{`{"ref":"4111/1111/1111/1111"}`, "card"},
		{`{"ref":4111111111111111}`, "card"},
		{`{"refs":[4111111111111111]}`, "card"},
	}
	for _, tc := range loud {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", h19URL, 200, tc.body),
		})
		if len(entries) != 1 || entries[0].Shape != tc.shape || !entries[0].Loud {
			t.Errorf("body %s: entries %+v, want one loud %s", tc.body, entries, tc.shape)
		}
	}
	quiet := []string{
		`{"ref":"gb29nwbk60161331926818"}`, // mod-97 fails
		`{"ref":4111111111111112}`,         // Luhn fails
		`{"ref":1797660861000}`,            // epoch-ms number, not a card
		`{"ref":42}`,
	}
	for _, body := range quiet {
		if entries := Analyze([]models.Exchange{
			ex("alice", "GET", h19URL, 200, body),
		}); len(entries) != 0 {
			t.Errorf("body %s flagged: %+v", body, entries)
		}
	}
}

// Case, fullwidth and homoglyph spellings of one identity
// aggregate into one entry, like the padded spelling
// already does; two genuinely different identities stay
// two.
func TestH19IdentityAggregation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("Alice", "GET", h19URL, 200, `{"email":"a@example.test"}`),
		ex("alice", "GET", h19URL, 200, `{"email":"b@example.test"}`),
		ex("\uff41lice", "GET", h19URL, 200, `{"email":"c@example.test"}`),
		ex("\u0430lice", "GET", h19URL, 200, `{"email":"d@example.test"}`),
		ex("bob", "GET", h19URL, 200, `{"email":"e@example.test"}`),
	})
	if len(entries) != 1 || entries[0].Hits != 5 ||
		!reflect.DeepEqual(entries[0].Identities, []string{"alice", "bob"}) {
		t.Errorf("identity spellings did not aggregate: %+v", entries)
	}
}
