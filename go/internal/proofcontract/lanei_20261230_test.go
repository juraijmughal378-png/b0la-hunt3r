package proofcontract

// Lane I 2026-12-30: pack-parsing probe — duplicate
// keys, secret leakage, hash/count recount, identity
// folding.
//
//   - Secret leakage: the free-text credential scan
//     knew token/password/secret/session assignments
//     but not the other exact credential names the
//     URL-parameter check (isCredentialName) and the
//     evidence scrubber already treat as credential
//     carriers — cookie=, credential=, private_key=,
//     auth=, jwt=, otp=, csrf=, sid=, access_key=,
//     mfa_code= and friends validated in oracle.detail
//     and shipped. A quoted multi-word value
//     (password="correct horse ...") also validated:
//     the capture stopped at the first space and the
//     short first word passed the placeholder check.
//     Authorization: Token/Digest schemes and the
//     X-Auth header carried values the same way.
//   - Parse errors echoed the offending object key
//     verbatim, so a duplicate/unknown key that is
//     itself credential-shaped leaked into whatever
//     logs the error (Validate problems were already
//     scrubbed, 2026-12-29; Parse was not).
//   - Identity folding: labels differing only by a
//     blank filler (Hangul filler, braille blank),
//     final sigma, micro sign, a ligature or a circled
//     digit folded to different strings, so a
//     self-replay under such a spelling of the owner
//     label passed as a distinct identity.
//
// All credential values below are runtime-constructed
// fakes, never static secret-shaped literals.

import (
	"strings"
	"testing"
)

func laneIFake() string {
	return strings.Join([]string{"fake", "value", "0123456789"}, "-")
}

func TestLaneI20261230CredentialNamesInFreeText(t *testing.T) {
	fake := laneIFake()
	for name, detail := range map[string]string{
		"cookie assign":              "saw cookie=" + fake,
		"credential assign":          "saw credential=" + fake,
		"credentials assign":         "saw credentials=" + fake,
		"private_key assign":         "saw private_key=" + fake,
		"private-key assign":         "saw private-key=" + fake,
		"auth assign":                "saw auth=" + fake,
		"jwt assign":                 "saw jwt=" + fake,
		"otp assign":                 "saw otp=12345678",
		"pin assign":                 "saw pin=12345678",
		"sig assign":                 "saw sig=" + fake,
		"csrf assign":                "saw csrf=" + fake,
		"xsrf assign":                "saw xsrf=" + fake,
		"sid assign":                 "saw sid=" + fake,
		"phpsessid assign":           "saw phpsessid=" + fake,
		"jsessionid assign":          "saw jsessionid=" + fake,
		"access_key assign":          "saw access_key=" + fake,
		"secret_key assign":          "saw secret_key=" + fake,
		"pwd assign":                 "saw pwd=" + fake,
		"pass assign":                "saw pass=" + fake,
		"bearer assign":              "saw bearer=" + fake,
		"authcode assign":            "saw authcode=" + fake,
		"passcode assign":            "saw passcode=" + fake,
		"mfa_code assign":            "saw mfa_code=" + fake,
		"verification_code":          "saw verification_code=" + fake,
		"quoted multiword":           `saw password="correct horse battery staple"`,
		"single multiword":           "saw password: 'correct horse battery staple'",
		"quoted token words":         `saw token="abc def ghi jkl"`,
		"xml cookie":                 "saw <cookie>" + fake + "</cookie>",
		"xml credential":             "saw <credential>" + fake + "</credential>",
		"xml auth":                   "saw <auth>" + fake + "</auth>",
		"xml private_key":            "saw <private_key>" + fake + "</private_key>",
		"xml multiword":              "saw <password>correct horse battery</password>",
		"x-auth header":              "saw X-Auth: " + fake,
		"auth header":                "saw Auth: " + fake,
		"authorization token scheme": "saw Authorization: Token " + fake,
		"authorization digest":       "saw Authorization: Digest username=alice, response=" + fake,
	} {
		pack := laneMPack()
		pack.Oracle.Detail = detail
		res := Validate(pack)
		if res.Valid {
			t.Errorf("%s: credential material validated in oracle.detail", name)
		}
		for _, problem := range res.Problems {
			if strings.Contains(problem, fake) {
				t.Errorf("%s: validation problem echoes the credential", name)
			}
		}
	}
	// Positive controls: metadata compounds and
	// placeholders in the same spellings stay valid.
	for name, detail := range map[string]string{
		"cookie policy":    "saw cookie_policy=strict-origin-when-cross",
		"auth type":        "saw auth_type=bearer-token-scheme",
		"author assign":    "saw author=alice-example-writer",
		"csrf enabled":     "saw csrf_enabled=true-everywhere",
		"pwd hint":         "saw pwd_hint=first-pet-name",
		"access key id":    "saw access_key_id=example-identifier-1",
		"mfa enabled":      "saw mfa_enabled=true-everywhere",
		"bearer type":      "saw bearer_type=jwt-access-token",
		"credential type":  "saw credential_type=oauth2-client-grant",
		"private key type": "saw private_key_type=rsa-4096-bit-key",
		"quoted redacted":  `saw password="<redacted>"`,
		"xml redacted":     "saw <cookie><redacted></cookie>",
		"auth required":    "the auth: required on every route",
	} {
		pack := laneMPack()
		pack.Oracle.Detail = detail
		if res := Validate(pack); !res.Valid {
			t.Errorf("%s rejected: %v", name, res.Problems)
		}
	}
}

func TestLaneI20261230ParseErrorsDoNotEchoSecretKeys(t *testing.T) {
	fake := laneIFake()
	for name, doc := range map[string]string{
		"duplicate secret key": `{"token=` + fake + `":1,"token=` + fake + `":2}`,
		"unknown secret key":   `{"cookie=` + fake + `":1}`,
		"duplicate marker key": `{"b0la-canary-` + strings.Repeat("ab", 16) +
			`":1,"b0la-canary-` + strings.Repeat("ab", 16) + `":2}`,
	} {
		_, err := Parse([]byte(doc))
		if err == nil {
			t.Errorf("%s: Parse accepted the document", name)
			continue
		}
		if strings.Contains(err.Error(), fake) ||
			strings.Contains(err.Error(), "b0la-canary-") {
			t.Errorf("%s: Parse error echoes the secret key: %v", name, err)
		}
	}
	// Positive control: an ordinary duplicate key is
	// still named, so diagnostics keep their value.
	_, err := Parse([]byte(`{"schema_version":2,"schema_version":1}`))
	if err == nil || !strings.Contains(err.Error(), "schema_version") {
		t.Errorf("ordinary duplicate key not named in error: %v", err)
	}
}

func TestLaneI20261230IdentityFoldingBlanksAndVariants(t *testing.T) {
	for name, pair := range map[string][2]string{
		"hangul filler":    {"alice", "alice\u3164"},
		"braille blank":    {"alice", "alice\u2800"},
		"halfwidth filler": {"alice", "alice\uffa0"},
		"choseong filler":  {"alice", "alice\u115f"},
		"final sigma":      {"\u03c3igma", "\u03c2igma"},
		"micro sign":       {"\u00b5ser", "\u03bcser"},
		"fi ligature":      {"file", "\ufb01le"},
		"ffi ligature":     {"office", "o\ufb03ce"},
		"circled digit":    {"user1", "user\u2460"},
		"circled zero":     {"user0", "user\u24ea"},
	} {
		if FoldIdentityLabel(pair[0]) != FoldIdentityLabel(pair[1]) {
			t.Errorf("%s: %q and %q fold apart (%q vs %q)",
				name, pair[0], pair[1],
				FoldIdentityLabel(pair[0]), FoldIdentityLabel(pair[1]))
		}
	}
	// A self-replay under a blank-filler spelling of
	// the owner label is not a distinct identity.
	pack := laneMPack()
	pack.Identities.AccessedAs = "alice\u3164"
	pack.Exchanges[1].Identity = "alice\u3164"
	pack.Exchanges[2].Identity = "alice\u3164"
	if res := Validate(pack); res.Valid {
		t.Errorf("blank-filler self-replay validated as distinct identities")
	}
	// Positive controls: genuinely distinct labels
	// still fold apart.
	for _, pair := range [][2]string{
		{"alice", "bob"}, {"alice", "alice2"},
		{"office", "officer"}, {"user1", "user2"},
	} {
		if FoldIdentityLabel(pair[0]) == FoldIdentityLabel(pair[1]) {
			t.Errorf("%q and %q must not fold together", pair[0], pair[1])
		}
	}
	if res := Validate(laneMPack()); !res.Valid {
		t.Errorf("baseline pack rejected: %v", res.Problems)
	}
}
