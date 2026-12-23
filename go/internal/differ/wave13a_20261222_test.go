package differ

import (
	"strings"
	"testing"
)

// Wave 13A hardening (2026-12-22): credential echo through
// surfaces wave 3B did not cover — embedded credentials in
// form-profile values/keys (the one profile with no embedded
// pass), *_key / basic_auth / pass credential field names in
// JSON, text, XML and HTML, separator-less spellings of the
// same names, more provider token shapes, and PGP private
// key blocks. Every case asserts both directions: the value
// never lands in normalised output or a diff, and a rotation
// of it alone is not a difference. Lookalikes (boarding_pass,
// public_key, recovery_key_status, passenger_name) stay
// content.

const wave13aSecret = "fixture-" + "secret-" + "value-" + "aaaa"
const wave13aSecretB = "fixture-" + "secret-" + "value-" + "bbbb"

func wave13aAssertFormMasked(t *testing.T, name, a, b, secretA string) {
	t.Helper()
	if out := NormalizeBodyAs(ProfileForm, a); strings.Contains(out, secretA) {
		t.Errorf("%s: secret echoed in form profile %q", name, out)
	}
	res := DiffAs(ProfileForm, a, b)
	if !res.Equal {
		t.Errorf("%s: rotation alone differs under form profile: %+v", name, res.Differences)
	}
	for _, d := range res.Differences {
		if strings.Contains(d.A+d.B+d.Path, secretA) {
			t.Errorf("%s: secret echoed in form diff %+v", name, d)
		}
	}
}

func TestWave13AFormEmbeddedCredentials(t *testing.T) {
	provider := "gh" + "p_" + "1234567890ABCDEFGHIJ1234"
	providerB := "gh" + "p_" + "1234567890ABCDEFGHIJ5678"
	jwt := "ey" + "JhbGciOiJIUzI1NiJ9" + ".ey" + "JzdWIiOiIxIn0." + "fixture-signature-aaaa"
	jwtB := "ey" + "JhbGciOiJIUzI1NiJ9" + ".ey" + "JzdWIiOiIxIn0." + "fixture-signature-bbbb"
	for _, tc := range []struct{ name, a, b, secret string }{
		{"provider token under note",
			"note=" + provider + "&id=7", "note=" + providerB + "&id=7", provider},
		{"bearer under note",
			"note=Bearer%20" + wave13aSecret + "&id=7",
			"note=Bearer%20" + wave13aSecretB + "&id=7", wave13aSecret},
		{"password assignment under note",
			"note=password%3D" + wave13aSecret + "&id=7",
			"note=password%3D" + wave13aSecretB + "&id=7", wave13aSecret},
		{"userinfo in redirect",
			"redirect=https%3A%2F%2Fuser%3A" + wave13aSecret + "%40example.test%2F&id=7",
			"redirect=https%3A%2F%2Fuser%3A" + wave13aSecretB + "%40example.test%2F&id=7",
			wave13aSecret},
		{"custom authorization under note",
			"note=Authorization%3A%20CustomScheme%20" + wave13aSecret,
			"note=Authorization%3A%20CustomScheme%20" + wave13aSecretB, wave13aSecret},
		{"jwt under note",
			"note=" + jwt + "&id=7", "note=" + jwtB + "&id=7", "fixture-signature-aaaa"},
	} {
		wave13aAssertFormMasked(t, tc.name, tc.a, tc.b, tc.secret)
	}
	// A secret-shaped form KEY is hashed, as in JSON: the
	// value never echoes, and distinct keys stay distinct.
	for _, tc := range []struct{ name, a, b, secret string }{
		{"provider token as form key",
			provider + "=1&id=7", providerB + "=1&id=7", provider},
		{"secret assignment as form key",
			"password%3D" + wave13aSecret + "=1&id=7",
			"password%3D" + wave13aSecretB + "=1&id=7", wave13aSecret},
	} {
		if out := NormalizeBodyAs(ProfileForm, tc.a); strings.Contains(out, tc.secret) {
			t.Errorf("%s: secret echoed in form profile %q", tc.name, out)
		}
		res := DiffAs(ProfileForm, tc.a, tc.b)
		if res.Equal {
			t.Errorf("%s: distinct secret keys normalised equal", tc.name)
		}
		for _, d := range res.Differences {
			if strings.Contains(d.A+d.B+d.Path, tc.secret) {
				t.Errorf("%s: secret echoed in form diff %+v", tc.name, d)
			}
		}
	}
	// Neighbouring content survives, and ordinary values and
	// an ID-shaped JWT (identifier signal, as in JSON) stay
	// different.
	if out := NormalizeBodyAs(ProfileForm, "note=Bearer%20"+wave13aSecret+"&id=7"); !strings.Contains(out, "id=7") {
		t.Errorf("form neighbour lost in %q", out)
	}
	if DiffAs(ProfileForm, "note=alice&id=7", "note=bob&id=7").Equal {
		t.Error("form ordinary value change normalised away")
	}
	if DiffAs(ProfileForm, "id="+jwt, "id="+jwtB).Equal {
		t.Error("form ID-shaped JWT change normalised away")
	}
	// A canary marker in a form value is proof material and
	// is preserved, with nothing around it leaking.
	canary := "b0la-canary-" + "0123456789abcdef0123456789abcdef"
	out := NormalizeBodyAs(ProfileForm, "note=password%3D"+wave13aSecret+"%20"+canary)
	if !strings.Contains(out, canary) || strings.Contains(out, wave13aSecret) {
		t.Errorf("form canary handling wrong: %q", out)
	}
}

func TestWave13ACredentialFieldNames(t *testing.T) {
	fields := []string{
		"recovery_key", "decryption_key", "license_key",
		"licence_key", "consumer_key", "app_key",
		"application_key", "activation_key", "product_key",
		"shared_key", "webhook_key", "basic_auth",
		"proxy_auth", "auth_header", "auth_value",
		"session_cookie", "otp_code", "cf_clearance",
		"pass", "db_pass", "user_pass", "login_pass",
		// Separator-less spellings of the same names.
		"accesskey", "signingkey", "encryptionkey",
		"masterkey", "sessionkey", "authkey", "bearertoken",
		"verificationcode", "sessioncookie", "otpcode",
		"recoverykey", "licensekey", "basicauth",
		"awssecretaccesskey", "onetimepassword",
	}
	for _, field := range fields {
		a := `{"` + field + `":"` + wave13aSecret + `","id":7}`
		b := `{"` + field + `":"` + wave13aSecretB + `","id":7}`
		wave3bAssertMasked(t, "json "+field, a, b, wave13aSecret)
		fa := field + "=" + wave13aSecret + "&id=7"
		fb := field + "=" + wave13aSecretB + "&id=7"
		wave13aAssertFormMasked(t, "form "+field, fa, fb, wave13aSecret)
	}
	// Text assignments for the underscore spellings.
	for _, field := range []string{
		"recovery_key", "decryption_key", "license_key",
		"consumer_key", "app_key", "activation_key",
		"product_key", "shared_key", "webhook_key",
		"auth_header", "auth_value", "session_cookie",
		"otp_code", "cf_clearance", "db_pass", "pass",
	} {
		wave3bAssertMasked(t, "text "+field,
			field+"="+wave13aSecret+" tail",
			field+"="+wave13aSecretB+" tail", wave13aSecret)
	}
	// Lookalikes and metadata stay content.
	for _, field := range []string{
		"boarding_pass", "public_key", "recovery_key_status",
		"license_key_type", "auth_method", "passenger_name",
		"key_id", "recovery_email",
	} {
		a := `{"` + field + `":"alpha-value"}`
		b := `{"` + field + `":"beta-value"}`
		if Diff(a, b).Equal {
			t.Errorf("%s lookalike/metadata change normalised away", field)
		}
	}
}

func TestWave13AXMLAndHTMLCredentialNames(t *testing.T) {
	for _, tc := range []struct{ name, a, b string }{
		{"recovery_key element",
			`<user><recovery_key>` + wave13aSecret + `</recovery_key></user>`,
			`<user><recovery_key>` + wave13aSecretB + `</recovery_key></user>`},
		{"basic_auth element",
			`<user><basic_auth>` + wave13aSecret + `</basic_auth></user>`,
			`<user><basic_auth>` + wave13aSecretB + `</basic_auth></user>`},
		{"pass element",
			`<user><pass>` + wave13aSecret + `</pass></user>`,
			`<user><pass>` + wave13aSecretB + `</pass></user>`},
		{"auth element",
			`<user><auth>` + wave13aSecret + `</auth></user>`,
			`<user><auth>` + wave13aSecretB + `</auth></user>`},
		{"license_key element",
			`<user><license_key>` + wave13aSecret + `</license_key></user>`,
			`<user><license_key>` + wave13aSecretB + `</license_key></user>`},
		{"recovery_key attribute",
			`<user recovery_key="` + wave13aSecret + `"></user>`,
			`<user recovery_key="` + wave13aSecretB + `"></user>`},
	} {
		if out := NormalizeBodyAs(ProfileXML, tc.a); strings.Contains(out, wave13aSecret) {
			t.Errorf("%s: secret echoed in XML profile %q", tc.name, out)
		}
		if res := DiffAs(ProfileXML, tc.a, tc.b); !res.Equal {
			t.Errorf("%s: rotation alone differs under XML profile: %+v", tc.name, res.Differences)
		}
		wave3bAssertMasked(t, "auto "+tc.name, tc.a, tc.b, wave13aSecret)
	}
	for _, name := range []string{
		"recovery_key", "license_key", "decryption_key",
		"consumer_key", "app_key", "activation_key",
		"product_key", "shared_key", "webhook_key",
		"basic_auth", "cf_clearance", "passphrase",
		"db_pass", "user_pass",
	} {
		a := `<form><input type="hidden" name="` + name + `" value="` + wave13aSecret + `"></form>`
		b := `<form><input type="hidden" name="` + name + `" value="` + wave13aSecretB + `"></form>`
		if out := NormalizeBodyAs(ProfileHTML, a); strings.Contains(out, wave13aSecret) {
			t.Errorf("html %s: secret echoed in HTML profile %q", name, out)
		}
		if res := DiffAs(ProfileHTML, a, b); !res.Equal {
			t.Errorf("html %s: rotation alone differs under HTML profile: %+v", name, res.Differences)
		}
		wave3bAssertMasked(t, "auto html "+name, a, b, wave13aSecret)
	}
	// A passenger_name input is content, not a credential.
	if DiffAs(ProfileHTML,
		`<form><input type="text" name="passenger_name" value="alice"></form>`,
		`<form><input type="text" name="passenger_name" value="bob"></form>`).Equal {
		t.Error("HTML passenger_name change normalised away")
	}
}

func TestWave13AProviderTokensAndPGP(t *testing.T) {
	// Assembled at run time so no credential-shaped literal
	// sits in the source tree.
	tokens := []string{
		"xoxe-" + "1-1234567890-abcdefghij",
		"pypi-" + "AgEIcHlwaS5vcmcCJ" + "1234567890abcdefghij",
		"shpat_" + "1234567890abcdef" + "1234567890abcdef",
		"shpss_" + "1234567890abcdef" + "1234567890abcdef",
		"sk_test_" + "1234567890abcdefghij1234",
		"rk_test_" + "1234567890abcdefghij1234",
		"r8_" + "1234567890abcdefghij" + "1234567890abcdefg",
		"SK" + "1234567890abcdef" + "1234567890abcdef",
		"dapi" + "1234567890abcdef" + "1234567890abcdef",
		"key-" + "1234567890abcdef" + "1234567890abcdef",
		"xnd_development_" + "1234567890abcdefghij1234",
		"xnd_public_" + "1234567890abcdefghij1234",
	}
	for _, tok := range tokens {
		// Rotation flips the last character, preserving
		// exact-length shapes (SK/dapi/key- hex tails).
		rotated := tok[:len(tok)-1] + "0"
		if tok[len(tok)-1] == '0' {
			rotated = tok[:len(tok)-1] + "1"
		}
		a := `{"note":"` + tok + `"}`
		b := `{"note":"` + rotated + `"}`
		if out := NormalizeBody(a); strings.Contains(out, tok) {
			t.Errorf("token %s... echoed in NormalizeBody %q", tok[:6], out)
		}
		if res := Diff(a, b); !res.Equal {
			t.Errorf("token %s... rotation alone differs: %+v", tok[:6], res.Differences)
		}
		res := Diff(`{"`+tok+`":1}`, `{}`)
		for _, d := range res.Differences {
			if strings.Contains(d.A+d.B+d.Path, tok) {
				t.Errorf("token key %s... echoed in diff %+v", tok[:6], d)
			}
		}
		// Form profile values too (wave 13A embedded pass).
		wave13aAssertFormMasked(t, "form token "+tok[:6],
			"note="+tok+"&id=7", "note="+rotated+"&id=7", tok)
	}

	keyLine := "Zm9vYmFy" + "Zml4dHVy" + "ZWtleW1h" + "dGVyaWFs" +
		"MTIzNDU2" + "Nzg5MA=="
	pgpA := "-----BEGIN " + "PGP " + "PRIVATE KEY BLOCK-----\n" +
		keyLine + "\n" +
		"-----END PGP " + "PRIVATE KEY BLOCK-----"
	pgpB := "-----BEGIN " + "PGP " + "PRIVATE KEY BLOCK-----\n" +
		"YmFyZm9v" + "Zml4dHVy" + "ZWtleW1h" + "dGVyaWFs" +
		"MTIzNDU2" + "Nzg5MA==\n" +
		"-----END PGP " + "PRIVATE KEY BLOCK-----"
	if out := NormalizeBody("key:\n" + pgpA); strings.Contains(out, keyLine) {
		t.Errorf("PGP key material echoed in NormalizeBody %q", out)
	}
	if res := Diff("key:\n"+pgpA, "key:\n"+pgpB); !res.Equal {
		t.Errorf("PGP rotation alone differs: %+v", res.Differences)
	}
	// Truncated PGP block (no END line) is still key material.
	truncated := "-----BEGIN " + "PGP " + "PRIVATE KEY BLOCK-----\n" + keyLine
	if out := NormalizeBody(truncated); strings.Contains(out, keyLine) {
		t.Errorf("truncated PGP key material echoed in %q", out)
	}
}
