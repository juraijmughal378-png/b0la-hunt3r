package differ

import (
	"strings"
	"testing"
)

// Wave 3B hardening (2026-12-22): credential echo through
// surfaces the earlier waves did not cover — secret-named
// fields beyond the original list, XML secret elements,
// HTML password inputs with innocuous names, more
// provider token shapes, PEM private keys, a custom
// Authorization scheme, and long OAuth code/key/state
// query values. Every case asserts both directions: the
// value never lands in normalised output or a diff, and a
// rotation of it alone is not a difference.

const wave3bSecret = "fixture-" + "secret-" + "value-" + "aaaa"
const wave3bSecretB = "fixture-" + "secret-" + "value-" + "bbbb"

func wave3bAssertMasked(t *testing.T, name, a, b, secretA string) {
	t.Helper()
	if out := NormalizeBody(a); strings.Contains(out, secretA) {
		t.Errorf("%s: secret echoed in NormalizeBody %q", name, out)
	}
	res := Diff(a, b)
	if !res.Equal {
		t.Errorf("%s: rotation alone differs: %+v", name, res.Differences)
	}
	for _, d := range res.Differences {
		if strings.Contains(d.A+d.B+d.Path, secretA) {
			t.Errorf("%s: secret echoed in diff %+v", name, d)
		}
	}
}

func TestWave3BSecretFieldNames(t *testing.T) {
	for _, field := range []string{
		"pin", "passcode", "code_verifier", "device_code",
		"user_code", "recovery_code", "backup_codes",
		"seed_phrase", "mnemonic", "client_assertion",
		"assertion", "saml_response", "magic_link",
	} {
		a := `{"` + field + `":"` + wave3bSecret + `","id":7}`
		b := `{"` + field + `":"` + wave3bSecretB + `","id":7}`
		wave3bAssertMasked(t, "json "+field, a, b, wave3bSecret)
		// Form profile has no base pass; it must mask too.
		fa := field + "=" + wave3bSecret + "&id=7"
		fb := field + "=" + wave3bSecretB + "&id=7"
		if res := DiffAs(ProfileForm, fa, fb); !res.Equal {
			t.Errorf("form %s: rotation alone differs: %+v", field, res.Differences)
		}
		if out := NormalizeBodyAs(ProfileForm, fa); strings.Contains(out, wave3bSecret) {
			t.Errorf("form %s: secret echoed in %q", field, out)
		}
	}
	// Metadata about these fields stays content.
	for _, field := range []string{"pin_length", "passcode_policy", "recovery_code_status"} {
		a := `{"` + field + `":"alpha-value"}`
		b := `{"` + field + `":"beta-value"}`
		if Diff(a, b).Equal {
			t.Errorf("%s metadata change normalised away", field)
		}
	}
}

func TestWave3BXMLSecretElements(t *testing.T) {
	for _, tc := range []struct{ name, a, b string }{
		{"password element",
			`<user><id>7</id><password>` + wave3bSecret + `</password></user>`,
			`<user><id>7</id><password>` + wave3bSecretB + `</password></user>`},
		{"namespaced api_key element",
			`<user><x:api_key>` + wave3bSecret + `</x:api_key></user>`,
			`<user><x:api_key>` + wave3bSecretB + `</x:api_key></user>`},
		{"access_token element with attrs",
			`<user><access_token type="bearer">` + wave3bSecret + `</access_token></user>`,
			`<user><access_token type="bearer">` + wave3bSecretB + `</access_token></user>`},
		{"pin element",
			`<user><pin>` + wave3bSecret + `</pin></user>`,
			`<user><pin>` + wave3bSecretB + `</pin></user>`},
		{"cdata password element",
			`<user><password><![CDATA[` + wave3bSecret + `]]></password></user>`,
			`<user><password><![CDATA[` + wave3bSecretB + `]]></password></user>`},
	} {
		if out := NormalizeBodyAs(ProfileXML, tc.a); strings.Contains(out, wave3bSecret) {
			t.Errorf("%s: secret echoed in XML profile %q", tc.name, out)
		}
		if res := DiffAs(ProfileXML, tc.a, tc.b); !res.Equal {
			t.Errorf("%s: rotation alone differs under XML profile: %+v", tc.name, res.Differences)
		}
		// Auto/text path must not echo it either.
		wave3bAssertMasked(t, "auto "+tc.name, tc.a, tc.b, wave3bSecret)
	}
	// Non-secret element text stays content under XML.
	if DiffAs(ProfileXML, `<user><name>alice</name></user>`,
		`<user><name>bob</name></user>`).Equal {
		t.Error("XML name change normalised away")
	}
}

func TestWave3BHTMLPasswordInputs(t *testing.T) {
	for _, tc := range []struct{ name, a, b string }{
		{"type password innocuous name",
			`<form><input type="password" name="field1" value="` + wave3bSecret + `"></form>`,
			`<form><input type="password" name="field1" value="` + wave3bSecretB + `"></form>`},
		{"value before type",
			`<form><input value="` + wave3bSecret + `" name="field1" type="password"></form>`,
			`<form><input value="` + wave3bSecretB + `" name="field1" type="password"></form>`},
		{"unquoted password input",
			`<form><input type=password name=field1 value=` + wave3bSecret + `></form>`,
			`<form><input type=password name=field1 value=` + wave3bSecretB + `></form>`},
		{"hidden pin input",
			`<form><input type="hidden" name="pin" value="` + wave3bSecret + `"></form>`,
			`<form><input type="hidden" name="pin" value="` + wave3bSecretB + `"></form>`},
	} {
		if out := NormalizeBodyAs(ProfileHTML, tc.a); strings.Contains(out, wave3bSecret) {
			t.Errorf("%s: secret echoed in HTML profile %q", tc.name, out)
		}
		if res := DiffAs(ProfileHTML, tc.a, tc.b); !res.Equal {
			t.Errorf("%s: rotation alone differs under HTML profile: %+v", tc.name, res.Differences)
		}
		wave3bAssertMasked(t, "auto "+tc.name, tc.a, tc.b, wave3bSecret)
	}
	// A plain text input value stays content.
	if DiffAs(ProfileHTML,
		`<form><input type="text" name="field1" value="alice"></form>`,
		`<form><input type="text" name="field1" value="bob"></form>`).Equal {
		t.Error("HTML text input change normalised away")
	}
}

func TestWave3BProviderTokensAndPEM(t *testing.T) {
	// Assembled at run time so no credential-shaped literal
	// sits in the source tree.
	tokens := []string{
		"whsec_" + "1234567890abcdefghij1234",
		"SG." + "1234567890abcde" + "fghij12" + "." + "1234567890abcdefghij" + "klmnopqrstuvwxyz1234567",
		"npm_" + "1234567890abcde" + "fghij1234567890abcd",
		"ya29." + "1234567890abcde" + "fghij1234567890",
		"hf_" + "1234567890abcde" + "fghij1234567890abcd",
		"gsk_" + "1234567890abcdefghij" + "1234567890abcdefghij",
		"dop_v1_" + "1234567890abcdef" + "1234567890abcdef" +
			"1234567890abcdef" + "1234567890abcd",
		"xapp-" + "1-1234567890-abcdefghij",
		"sq0atp-" + "1234567890abcdefghij12",
		"pplx-" + "1234567890abcdefghij" + "1234567890abcdefghij",
		"123456789" + ":AA" + "1234567890abcde" + "fghij1234567890abc",
	}
	for _, tok := range tokens {
		a := `{"note":"` + tok + `"}`
		b := `{"note":"` + tok + `x"}`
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
		res = Diff("prefix "+tok+" suffix", "prefix other suffix")
		for _, d := range res.Differences {
			if strings.Contains(d.A+d.B, tok) {
				t.Errorf("text token %s... echoed in diff %+v", tok[:6], d)
			}
		}
	}

	keyLine := "Zm9vYmFy" + "Zml4dHVy" + "ZWtleW1h" + "dGVyaWFs" +
		"MTIzNDU2" + "Nzg5MA=="
	pemA := "-----BEGIN " + "PRIVATE KEY-----\n" +
		keyLine + "\n" +
		"-----END " + "PRIVATE KEY-----"
	pemB := "-----BEGIN " + "PRIVATE KEY-----\n" +
		"YmFyZm9v" + "Zml4dHVy" + "ZWtleW1h" + "dGVyaWFs" +
		"MTIzNDU2" + "Nzg5MA==\n" +
		"-----END " + "PRIVATE KEY-----"
	if out := NormalizeBody("key:\n" + pemA); strings.Contains(out, keyLine) {
		t.Errorf("PEM key material echoed in NormalizeBody %q", out)
	}
	if res := Diff("key:\n"+pemA, "key:\n"+pemB); !res.Equal {
		t.Errorf("PEM rotation alone differs: %+v", res.Differences)
	}
	// In a JSON string value too (escaped newlines).
	ja := `{"note":"` + strings.ReplaceAll(pemA, "\n", `\n`) + `"}`
	jb := `{"note":"` + strings.ReplaceAll(pemB, "\n", `\n`) + `"}`
	if out := NormalizeBody(ja); strings.Contains(out, keyLine) {
		t.Errorf("PEM key material echoed in JSON NormalizeBody %q", out)
	}
	if res := Diff(ja, jb); !res.Equal {
		t.Errorf("JSON PEM rotation alone differs: %+v", res.Differences)
	}
}

func TestWave3BAuthorizationCustomScheme(t *testing.T) {
	a := "Authorization: CustomScheme " + wave3bSecret + " tail"
	b := "Authorization: CustomScheme " + wave3bSecretB + " tail"
	wave3bAssertMasked(t, "custom scheme", a, b, wave3bSecret)
	ja := `{"note":"Authorization: CustomScheme ` + wave3bSecret + `"}`
	jb := `{"note":"Authorization: CustomScheme ` + wave3bSecretB + `"}`
	wave3bAssertMasked(t, "json custom scheme", ja, jb, wave3bSecret)
	// A scheme-less Authorization value is the credential
	// itself and must not survive either.
	wave3bAssertMasked(t, "scheme-less authorization",
		"Authorization: "+wave3bSecret+" tail",
		"Authorization: "+wave3bSecretB+" tail", wave3bSecret)
}

func TestWave3BLongCodeKeyStateQueryValues(t *testing.T) {
	for _, param := range []string{"code", "key", "state"} {
		a := "https://example.test/cb?" + param + "=" + wave3bSecret + "&next=/home"
		b := "https://example.test/cb?" + param + "=" + wave3bSecretB + "&next=/home"
		wave3bAssertMasked(t, "query "+param, a, b, wave3bSecret)
		if out := NormalizeBody(a); !strings.Contains(out, "next=/home") {
			t.Errorf("query %s: neighbouring parameter lost in %q", param, out)
		}
		// Form profile: same names, long values.
		fa := param + "=" + wave3bSecret + "&next=/home"
		fb := param + "=" + wave3bSecretB + "&next=/home"
		if res := DiffAs(ProfileForm, fa, fb); !res.Equal {
			t.Errorf("form %s: rotation alone differs: %+v", param, res.Differences)
		}
		if out := NormalizeBodyAs(ProfileForm, fa); strings.Contains(out, wave3bSecret) {
			t.Errorf("form %s: secret echoed in %q", param, out)
		}
	}
	// Short code/key/state values are content (status codes,
	// country codes, UI state), not credentials.
	for _, pair := range [][2]string{
		{"https://example.test/x?code=200", "https://example.test/x?code=404"},
		{"https://example.test/x?key=US", "https://example.test/x?key=PK"},
		{"https://example.test/x?state=open", "https://example.test/x?state=closed"},
	} {
		if Diff(pair[0], pair[1]).Equal {
			t.Errorf("short query value change normalised away: %s vs %s", pair[0], pair[1])
		}
	}
	if DiffAs(ProfileForm, "code=200", "code=404").Equal {
		t.Error("form short code change normalised away")
	}
}
