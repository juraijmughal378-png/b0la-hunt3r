package signals

import (
	"strings"
	"testing"
)

// Review 2026-12-30b (lane BF, wave 8 second pass):
// new secret-label families whose sensitive word is a
// modifier or neither half alone — OAuth/device/login
// codes, magic/reset links, service-account and
// decryption keys, credential headers/data, connection
// URIs and webhook URLs, OTP seeds, and PII labels
// (passport/tax/account numbers, date of birth) —
// named no sensitive segment, so a short labelled value
// reached the roll-up verbatim in glued, colon, bare,
// spaced two/three-word and JSON spellings alike.
// Separately, two signals differing only in dynamic
// content (request/trace/correlation ID, ETag, ISO
// timestamp in the detail) counted as two, inflating
// the roll-up, while distinct hosts/identities and hit
// counts are real distinctions and must stay two.
// Planted value is a synthetic test shape too short to
// flag on shape alone.
func TestReview20261230bNewLabelFamiliesRedacted(t *testing.T) {
	secret := "hunter2x9"
	for _, label := range []string{
		// Code / link family.
		"authorizationCode", "deviceCode", "userCode",
		"loginCode", "smsCode", "emailCode", "oneTimeCode",
		"otpCode", "magicLink", "loginLink", "resetLink",
		"inviteLink", "activationLink", "verificationLink",
		// Key / seed family.
		"serviceAccountKey", "storageAccountKey",
		"consumerKey", "decryptionKey", "cipherKey",
		"aesKey", "securityKey", "keyMaterial",
		"recoveryKeys", "accessKeys",
		"otpSeed", "totpSeed", "mfaSeed",
		// Header / data / hash head nouns.
		"authorizationHeader", "authHeader", "tokenHeader",
		"cookieHeader", "secretHeader", "secretData",
		"tokenData", "credentialHash", "credentialData",
		// Connection / webhook / provisioning URIs.
		"dsn", "databaseUrl", "dbUrl", "connectionUri",
		"mongoUri", "redisUrl", "totpUri", "otpAuthUrl",
		"webhookUrl", "slackWebhook", "discordWebhook",
		// Assertion / ticket / answer family.
		"clientAssertion", "samlAssertion",
		"kerberosTicket", "biometricTemplate",
		"securityQuestionAnswer", "challengeAnswer",
		// PII labels.
		"passportNumber", "taxId", "nationalId",
		"accountNumber", "routingNumber", "cardNumber",
		"creditCard", "debitCard", "dateOfBirth",
		"birthDate", "maidenName", "socialSecurityNumber",
		"driversLicense", "bankAccount", "phoneNumber",
		"mobileNumber",
	} {
		for _, in := range []string{
			label + "=" + secret,
			label + ": " + secret,
			label + " " + secret,
			`{"` + label + `":"` + secret + `"}`,
		} {
			if got := cleanSignalField("detail " + in + " end"); strings.Contains(got, secret) {
				t.Errorf("cleanSignalField(%q) = %q, leaked labelled value", in, got)
			}
		}
		if !signalSensitiveLabel(label) {
			t.Errorf("signalSensitiveLabel(%q) = false", label)
		}
	}
	// Spaced two/three-word spellings of the same labels.
	for _, in := range []string{
		"authorization code: " + secret,
		"authorization code " + secret,
		"one time code: " + secret,
		"magic link: " + secret,
		"service account key: " + secret,
		"passport number: " + secret,
		"date of birth: " + secret,
		"social security number: " + secret,
		"phone number " + secret,
	} {
		if got := cleanSignalField("detail " + in + " end"); strings.Contains(got, secret) {
			t.Errorf("cleanSignalField(%q) = %q, leaked spaced labelled value", in, got)
		}
	}
	// Positive controls: counts, status/country/error
	// codes, lookalike suffixes, public/account names,
	// stoplist prose and dynamic IDs in rendered detail
	// are not secrets and stay byte-identical.
	for _, in := range []string{
		"statusCode=200",
		"countryCode=PK",
		"errorCode=500",
		"authorizationCodeCount=3",
		"magicLinkCount=3",
		"seedCount=3",
		"tokenCount: 123456 observed",
		"syntaxId=abc12345xyz",
		"internationalId=abc12345xyz",
		"publicKey: abc12345xyz observed",
		"accessKeyId: abc12345xyz observed",
		"serviceAccountName: alice observed",
		"databaseHost: db.lab.test observed",
		"webhookEndpoint: /hooks/incoming observed",
		"authorization code observed in response",
		"magicLink observed in response",
		"requestId=abc12345x served",
		"GET /api/profile served 200",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}

// Dynamic-only duplicates count once; host, identity and
// hit-count distinctions count twice.
func TestReview20261230bDynamicDuplicateCounting(t *testing.T) {
	mk := func(detail string) Signal {
		return makeSignal("adminpath", "privileged_route_open",
			"GET /api/admin/users", detail, true)
	}
	for _, pair := range [][2]string{
		{"served 200 requestId=abc12345x hits=3",
			"served 200 requestId=def67890y hits=3"},
		{"served 200 traceId=abc12345x hits=3",
			"served 200 trace-id=def67890y hits=3"},
		{"served 200 correlation_id=abc12345x",
			"served 200 correlation_id=def67890y"},
		{"served 200 etag=abc12345x", "served 200 etag=def67890y"},
		{"served 200 at 2026-12-30T10:00:00Z",
			"served 200 at 2026-12-30T10:05:31Z"},
	} {
		if got := dedupeSignals([]Signal{mk(pair[0]), mk(pair[1])}); len(got) != 1 {
			t.Errorf("dynamic-only duplicate counted %d: %q vs %q",
				len(got), pair[0], pair[1])
		}
	}
	for _, pair := range [][2]string{
		{"served 200 on a.lab.test identities alice",
			"served 200 on b.lab.test identities alice"},
		{"served 200 identities alice",
			"served 200 identities bob"},
		{"served 200 requestId=abc12345x hits=3",
			"served 200 requestId=def67890y hits=4"},
		{"served 200 statuses 200", "served 200 statuses 403"},
	} {
		if got := dedupeSignals([]Signal{mk(pair[0]), mk(pair[1])}); len(got) != 2 {
			t.Errorf("distinct signals collapsed to %d: %q vs %q",
				len(got), pair[0], pair[1])
		}
	}
	if summary := Summary(dedupeSignals([]Signal{
		mk("served 200 requestId=abc12345x"),
		mk("served 200 requestId=def67890y"),
	})); summary != "1 signal(s), 1 loud" {
		t.Errorf("Summary(dynamic duplicates) = %q", summary)
	}
}
