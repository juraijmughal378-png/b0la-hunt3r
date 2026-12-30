package signals

import (
	"strings"
	"testing"
)

// Review 2026-12-30c (lane CK, wave 12 third pass):
// PKCE and product/network key labels, seed/phrase
// variants, a secret code / PIN number, and bare
// jwt/ssn/iban/sort-code labels named no sensitive
// segment, so a short labelled value reached the roll-up
// verbatim. Separately the dynamic-duplicate normaliser
// missed query-glued and vendor trace IDs, timing values
// and a space-separated timestamp, while a bare dynamic
// label swallowed the following word whatever it was —
// collapsing signals that differ in hit count or outcome.
// Planted value is a synthetic test shape too short to
// flag on shape alone.
func TestReview20261230cNewLabelFamiliesRedacted(t *testing.T) {
	secret := "hunter2x9"
	for _, label := range []string{
		// PKCE family.
		"codeVerifier",
		"code_verifier", "secretCode", "pinNumber",
		// Seed / phrase variants.
		"recoverySeed", "backupSeed", "seedWords",
		"secretPhrase", "securityPhrase", "recoveryWords",
		// Product / network keys.
		"licenseKey", "productKey", "activationKey",
		"registrationKey", "wifiKey", "wpaKey",
		"presharedKey", "networkKey",
		// Bare credential / PII labels.
		"jwt", "ssn", "iban", "sortCode", "ntlmHash",
		"cnicNumber", "nationalInsuranceNumber",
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
	// Spaced spellings of the same labels.
	for _, in := range []string{
		"code verifier: " + secret,
		"secret code: " + secret,
		"pin number: " + secret,
		"recovery seed: " + secret,
		"seed words: " + secret,
		"license key: " + secret,
		"wifi key: " + secret,
		"sort code: " + secret,
	} {
		if got := cleanSignalField("detail " + in + " end"); strings.Contains(got, secret) {
			t.Errorf("cleanSignalField(%q) = %q, leaked spaced labelled value", in, got)
		}
	}
	// Positive controls: counts, a public PKCE challenge,
	// database/cache key names, a public key and stoplist
	// prose are not secrets and stay byte-identical.
	for _, in := range []string{
		"oauthCodeCount=3",
		"licenseKeyCount=3",
		"jwtCount=3",
		"ssnCount=3",
		"seedCount=3",
		"pinCount: 123456 observed",
		"codeChallenge: abc12345xyz observed",
		"primaryKey: user_id observed",
		"foreignKey: orders_id observed",
		"sortKey: created_at observed",
		"cacheKey: profile observed",
		"publicKey: abc12345xyz observed",
		"jwt observed in response",
		"license observed in response",
		"GET /api/profile served 200",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}

// Dynamic-only duplicates count once in their vendor,
// query-glued, timing and spaced-timestamp spellings;
// a bare dynamic label must not swallow a following
// hit count or outcome word.
func TestReview20261230cDynamicDuplicateCounting(t *testing.T) {
	mk := func(detail string) Signal {
		return makeSignal("adminpath", "privileged_route_open",
			"GET /api/admin/users", detail, true)
	}
	for _, pair := range [][2]string{
		{"served 200 ?requestId=abc12345x hits=3",
			"served 200 ?requestId=def67890y hits=3"},
		{"served 200 page=1&traceId=abc12345x",
			"served 200 page=1&traceId=def67890y"},
		{"served 200 x-correlation-id=abc12345x",
			"served 200 x-correlation-id=def67890y"},
		{"served 200 x-trace-id=abc12345x",
			"served 200 x-trace-id=def67890y"},
		{"served 200 cf-ray=abc12345x", "served 200 cf-ray=def67890y"},
		{"served 200 traceparent=abc12345x",
			"served 200 traceparent=def67890y"},
		{"served 200 x-amzn-requestid=abc12345x",
			"served 200 x-amzn-requestid=def67890y"},
		{"served 200 took 12ms", "served 200 took 15ms"},
		{"served 200 elapsedMs=12", "served 200 elapsedMs=99"},
		{"served 200 duration=12ms", "served 200 duration=99ms"},
		{"served 200 at 2026-12-30 10:00:00",
			"served 200 at 2026-12-30 10:05:31"},
		{"served 200 timestamp=1735689600",
			"served 200 timestamp=1735689999"},
	} {
		if got := dedupeSignals([]Signal{mk(pair[0]), mk(pair[1])}); len(got) != 1 {
			t.Errorf("dynamic-only duplicate counted %d: %q vs %q",
				len(got), pair[0], pair[1])
		}
	}
	for _, pair := range [][2]string{
		{"served 200 requestId hits=3", "served 200 requestId hits=4"},
		{"served 200 etag observed", "served 200 etag missing"},
		{"served 200 took 12ms hits=3", "served 200 took 15ms hits=4"},
		{"served 200 on a.lab.test", "served 200 on b.lab.test"},
		{"served 200 identities alice", "served 200 identities bob"},
		{"served 200 statuses 200", "served 200 statuses 403"},
	} {
		if got := dedupeSignals([]Signal{mk(pair[0]), mk(pair[1])}); len(got) != 2 {
			t.Errorf("distinct signals collapsed to %d: %q vs %q",
				len(got), pair[0], pair[1])
		}
	}
}
