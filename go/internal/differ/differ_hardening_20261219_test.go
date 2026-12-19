package differ

import (
	"strings"
	"testing"
)

// Adversarial hardening, 2026-12-19. Focus: dynamic-content
// normalisation false positives/negatives and secret leakage.
// The cases below were probed against the pre-fix differ:
// session-cookie names (session, sid, PHPSESSID, connect.sid),
// pass_word / one_time_code / signature-style field names,
// Authorization schemes other than Bearer/Basic, Digest
// response hashes, cookie headers whose session pair is not
// first, token-only URL userinfo, HTML meta/hidden-input
// CSRF values, signed-URL parameters and secret-shaped object
// keys all leaked fixture values into normalised output (and
// reported rotation as a difference). In the other direction,
// metadata fields that merely mention a secret (csrf_token_type,
// nonce_length, token_issuer, …) and identifier-shaped values
// under account_number / file_hash-style keys were masked into
// false equality. Fixtures are invented fixture-* values only.

func hardening20261219NoLeak(t *testing.T, a, b string) {
	t.Helper()
	if got := NormalizeBody(a); strings.Contains(got, "fixture-") {
		t.Errorf("fixture secret leaked in NormalizeBody(%q) = %s", a, got)
	}
	for _, d := range Diff(a, b).Differences {
		if strings.Contains(d.A+d.B+d.Path, "fixture-") {
			t.Errorf("fixture secret leaked in diff %+v (%q vs %q)", d, a, b)
		}
	}
}

// Rotating secret material in embedded/header/HTML forms must
// normalise away and never appear in output, whatever position
// it sits in.
func TestHardening20261219EmbeddedSecretsNeverLeak(t *testing.T) {
	pairs := [][2]string{
		// Authorization schemes beyond Bearer/Basic.
		{"Authorization: Token fixture-auth-aaaa",
			"Authorization: Token fixture-auth-bbbb"},
		{"Authorization: ApiKey fixture-auth-aaaa",
			"Authorization: ApiKey fixture-auth-bbbb"},
		{`{"note":"Authorization: Token fixture-auth-aaaa","v":1}`,
			`{"note":"Authorization: Token fixture-auth-bbbb","v":1}`},
		// Digest: the response hash (and nonce) rotate.
		{`Authorization: Digest username="alice", realm="x", nonce="fixture-nonce-aaaa", uri="/x", response="fixture-response-aaaa"`,
			`Authorization: Digest username="alice", realm="x", nonce="fixture-nonce-bbbb", uri="/x", response="fixture-response-bbbb"`},
		// AWS SigV4: credential scope and signature rotate.
		{"Authorization: AWS4-HMAC-SHA256 Credential=fixture-access-aaaa/20261219/eu/s3/aws4_request, SignedHeaders=host, Signature=fixture-sig-aaaa",
			"Authorization: AWS4-HMAC-SHA256 Credential=fixture-access-bbbb/20261220/eu/s3/aws4_request, SignedHeaders=host, Signature=fixture-sig-bbbb"},
		// Cookie header: session pair not first; theme is content.
		{"Cookie: theme=dark; session=fixture-sess-aaaa",
			"Cookie: theme=dark; session=fixture-sess-bbbb"},
		{"Cookie: theme=dark; PHPSESSID=fixture-sess-aaaa",
			"Cookie: theme=dark; PHPSESSID=fixture-sess-bbbb"},
		{"Cookie: theme=dark; connect.sid=fixture-sess-aaaa",
			"Cookie: theme=dark; connect.sid=fixture-sess-bbbb"},
		{"Cookie: theme=dark; remember_me=fixture-sess-aaaa",
			"Cookie: theme=dark; remember_me=fixture-sess-bbbb"},
		// Bare session/secret assignments (query, form, prose).
		{"session=fixture-sess-aaaa&next=/home",
			"session=fixture-sess-bbbb&next=/home"},
		{"sid=fixture-sess-aaaa&next=/home",
			"sid=fixture-sess-bbbb&next=/home"},
		{"aws_secret_access_key=fixture-aws-aaaa",
			"aws_secret_access_key=fixture-aws-bbbb"},
		{"encryption_key=fixture-key-aaaa", "encryption_key=fixture-key-bbbb"},
		{"signing_key=fixture-key-aaaa", "signing_key=fixture-key-bbbb"},
		{"otp=fixture-otp-aaaa", "otp=fixture-otp-bbbb"},
		{"auth=fixture-auth-aaaa&next=/home", "auth=fixture-auth-bbbb&next=/home"},
		// Token-only URL userinfo (no password part).
		{"clone https://fixture-token-aaaa@example.com/x.git now",
			"clone https://fixture-token-bbbb@example.com/x.git now"},
		{`{"url":"https://fixture-token-aaaa@example.com/x.git"}`,
			`{"url":"https://fixture-token-bbbb@example.com/x.git"}`},
		// Signed URLs: signature and expiry rotate together.
		{`{"url":"https://example.com/f?sig=fixture-sig-aaaa&expires=1764750000"}`,
			`{"url":"https://example.com/f?sig=fixture-sig-bbbb&expires=1799999999"}`},
		{`{"url":"https://example.com/f?X-Amz-Date=20261219T100000Z&X-Amz-Signature=fixture-sig-aaaa"}`,
			`{"url":"https://example.com/f?X-Amz-Date=20261220T100000Z&X-Amz-Signature=fixture-sig-bbbb"}`},
		// HTML dynamic values: meta tags and hidden inputs, both
		// attribute orders, both quote styles, unquoted.
		{`<meta name="csrf-token" content="fixture-csrf-aaaa">`,
			`<meta name="csrf-token" content="fixture-csrf-bbbb">`},
		{`<meta content='fixture-csrf-aaaa' name='csrf-token'>`,
			`<meta content='fixture-csrf-bbbb' name='csrf-token'>`},
		{`<input type="hidden" name="authenticity_token" value="fixture-csrf-aaaa">`,
			`<input type="hidden" name="authenticity_token" value="fixture-csrf-bbbb">`},
		{`<input value="fixture-view-aaaa" name="__VIEWSTATE" type="hidden">`,
			`<input value="fixture-view-bbbb" name="__VIEWSTATE" type="hidden">`},
		{`<input type="password" name="user[password]" value="fixture-pw-aaaa">`,
			`<input type="password" name="user[password]" value="fixture-pw-bbbb">`},
		{`<input type=hidden name=csrf_token value=fixture-csrf-aaaa>`,
			`<input type=hidden name=csrf_token value=fixture-csrf-bbbb>`},
		{`{"note":"<meta name='csrf-token' content='fixture-csrf-aaaa'>"}`,
			`{"note":"<meta name='csrf-token' content='fixture-csrf-bbbb'>"}`},
	}
	for _, pair := range pairs {
		if !Diff(pair[0], pair[1]).Equal {
			t.Errorf("secret rotation reported as diff: %q vs %q (%+v)",
				pair[0], pair[1], Diff(pair[0], pair[1]).Differences)
		}
		hardening20261219NoLeak(t, pair[0], pair[1])
	}
	// Content next to a masked cookie pair stays content.
	if Diff("Cookie: theme=dark; session=fixture-sess-aaaa",
		"Cookie: theme=light; session=fixture-sess-aaaa").Equal {
		t.Error("cookie theme change normalised away")
	}
	// Non-secret HTML fields stay content.
	if Diff(`<input name="username" value="alice">`,
		`<input name="username" value="bob">`).Equal {
		t.Error("username input value normalised away")
	}
	if Diff(`<meta name="description" content="alice">`,
		`<meta name="description" content="bob">`).Equal {
		t.Error("description meta content normalised away")
	}
}

// Secret-shaped field names the classifier missed: rotation
// masks, absence/null state does not, values never leak.
func TestHardening20261219SecretFieldNames(t *testing.T) {
	for _, key := range []string{
		"session", "sid", "PHPSESSID", "connect.sid", "laravel_session",
		"session_value", "session_id_value", "pass_word", "passWord",
		"one_time_code", "auth_code", "login_code", "security_code",
		"cvv", "signature", "webhook_signature", "service_account_key",
		"ssh_key", "card_number",
	} {
		a := `{"` + key + `":"fixture-secret-aaaa","v":1}`
		b := `{"` + key + `":"fixture-secret-bbbb","v":1}`
		if !Diff(a, b).Equal {
			t.Errorf("secret field %q rotation reported as diff", key)
		}
		hardening20261219NoLeak(t, a, b)
		if Diff(`{"`+key+`":null}`, a).Equal {
			t.Errorf("secret field %q null vs value normalised equal", key)
		}
	}
}

// A secret embedded in an object KEY (userinfo, JWT, auth
// header, HTML form) is hashed out of output and paths, while
// distinct keys stay distinct.
func TestHardening20261219SecretShapedKeys(t *testing.T) {
	jwtA, jwtB := hardeningJWT("alice"), hardeningJWT("bob")
	pairs := [][2]string{
		{`{"https://user:fixture-pw-aaaa@example.com":1}`,
			`{"https://user:fixture-pw-bbbb@example.com":1}`},
		{`{"tok ` + jwtA + `":1}`, `{"tok ` + jwtB + `":1}`},
		{`{"Authorization: Token fixture-auth-aaaa":1}`,
			`{"Authorization: Token fixture-auth-bbbb":1}`},
		{`{"session=fixture-sess-aaaa":1}`, `{"session=fixture-sess-bbbb":1}`},
	}
	for _, pair := range pairs {
		res := Diff(pair[0], pair[1])
		if res.Equal {
			t.Errorf("distinct secret-shaped keys normalised equal: %q vs %q",
				pair[0], pair[1])
		}
		if got := NormalizeBody(pair[0]); strings.Contains(got, "fixture-") ||
			strings.Contains(got, jwtA) {
			t.Errorf("secret-shaped key leaked in NormalizeBody: %s", got)
		}
		for _, d := range res.Differences {
			if strings.Contains(d.A+d.B+d.Path, "fixture-") ||
				strings.Contains(d.A+d.B+d.Path, jwtA) {
				t.Errorf("secret-shaped key leaked in diff %+v", d)
			}
		}
	}
}

// Metadata about a secret is content, not the secret: fields
// that merely mention csrf/token/secret/cookie must not be
// masked into false equality.
func TestHardening20261219MetadataFieldsStayContent(t *testing.T) {
	for _, pair := range [][2]string{
		{`{"csrf_token_type":"form"}`, `{"csrf_token_type":"header"}`},
		{`{"csrf_mode":"strict"}`, `{"csrf_mode":"lax"}`},
		{`{"nonce_length":12}`, `{"nonce_length":16}`},
		{`{"xsrf_cookie_name":"_xsrf"}`, `{"xsrf_cookie_name":"_csrf"}`},
		{`{"token_issuer":"alice"}`, `{"token_issuer":"bob"}`},
		{`{"token_version":"v1"}`, `{"token_version":"v2"}`},
		{`{"secret_owner":"alice"}`, `{"secret_owner":"bob"}`},
		{`{"api_key_name":"prod"}`, `{"api_key_name":"staging"}`},
		{`{"cookie_domain":"a.example.com"}`, `{"cookie_domain":"b.example.com"}`},
		{`{"authorization_scheme":"Bearer"}`, `{"authorization_scheme":"Digest"}`},
		{`{"password_status":"active"}`, `{"password_status":"expired"}`},
		{`{"signature_status":"valid"}`, `{"signature_status":"invalid"}`},
		// Embedded metadata assignments stay content too.
		{"token_type=Bearer", "token_type=MAC"},
		{"secret_question=pet", "secret_question=city"},
	} {
		if Diff(pair[0], pair[1]).Equal {
			t.Errorf("metadata difference normalised equal: %s vs %s",
				pair[0], pair[1])
		}
	}
}

// Identifier/integrity values keep their shape signal even when
// the shape alone (epoch digits, long hex) would mask under a
// generic key: different account numbers / hashes are diffs.
func TestHardening20261219IdentifierShapesStayContent(t *testing.T) {
	hexA, hexB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, pair := range [][2]string{
		{`{"account_number":"1764750000"}`, `{"account_number":"1764750001"}`},
		{`{"phone_number":"1764750000"}`, `{"phone_number":"1764750001"}`},
		{`{"invoice_number":"1764750000"}`, `{"invoice_number":"1764750001"}`},
		{`{"tracking_number":"` + hexA + `"}`, `{"tracking_number":"` + hexB + `"}`},
		{`{"file_hash":"` + hexA + `"}`, `{"file_hash":"` + hexB + `"}`},
		{`{"checksum":"` + hexA + `"}`, `{"checksum":"` + hexB + `"}`},
		{`{"etag":"` + hexA + `"}`, `{"etag":"` + hexB + `"}`},
		{`{"username":"` + hexA + `"}`, `{"username":"` + hexB + `"}`},
	} {
		if Diff(pair[0], pair[1]).Equal {
			t.Errorf("identifier/integrity difference normalised equal: %s vs %s",
				pair[0], pair[1])
		}
	}
	// The same shapes under generic keys still mask (existing
	// design), and a secret embedded under a content-shape key
	// is still masked rather than preserved verbatim.
	if !Diff(`{"seen":"1764750000"}`, `{"seen":"1799999999"}`).Equal {
		t.Error("generic epoch string no longer masked")
	}
	a := `{"file_hash":"Bearer fixture-auth-aaaa"}`
	b := `{"file_hash":"Bearer fixture-auth-bbbb"}`
	if !Diff(a, b).Equal {
		t.Error("embedded bearer under content-shape key reported as diff")
	}
	hardening20261219NoLeak(t, a, b)
}

// Dynamic timestamp spellings beyond ISO-8601/epoch-seconds:
// HTTP-date (RFC 1123), epoch microseconds/nanoseconds and
// fractional epoch strings rotate away; lookalikes stay content.
func TestHardening20261219DynamicTimestampForms(t *testing.T) {
	for _, pair := range [][2]string{
		{`{"seen":"Sat, 19 Dec 2026 10:00:00 GMT"}`,
			`{"seen":"Sun, 20 Dec 2026 11:00:00 GMT"}`},
		{"Date: Sat, 19 Dec 2026 10:00:00 GMT",
			"Date: Sun, 20 Dec 2026 11:00:00 GMT"},
		{`{"seen":"1764750000000000"}`, `{"seen":"1799999999000000"}`},
		{`{"seen":"1764750000000000000"}`, `{"seen":"1799999999000000000"}`},
		{`{"seen":"1764750000.123"}`, `{"seen":"1799999999.999"}`},
	} {
		if !Diff(pair[0], pair[1]).Equal {
			t.Errorf("timestamp rotation reported as diff: %s vs %s",
				pair[0], pair[1])
		}
	}
	if Diff(`{"seen":"Sat, 99 Dec 2026 25:00:00 GMT"}`,
		`{"seen":"Sun, 98 Dec 2026 26:00:00 GMT"}`).Equal {
		t.Error("invalid HTTP-date lookalike masked as timestamp")
	}
	// A canary inside an HTML secret value survives as the
	// marker alone; the surrounding fixture value does not leak.
	markerA := "b0la-canary-" + strings.Repeat("a", 32)
	markerB := "b0la-canary-" + strings.Repeat("b", 32)
	a := `<input name="csrf_token" value="fixture-csrf-` + markerA + `">`
	b := `<input name="csrf_token" value="fixture-csrf-` + markerB + `">`
	if Diff(a, b).Equal {
		t.Error("canary difference inside HTML secret value normalised away")
	}
	if got := NormalizeBody(a); !strings.Contains(got, markerA) ||
		strings.Contains(got, "fixture-csrf") {
		t.Errorf("canary in HTML secret value: NormalizeBody = %s", got)
	}
}
