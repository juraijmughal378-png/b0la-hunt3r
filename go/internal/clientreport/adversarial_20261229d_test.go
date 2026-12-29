package clientreport

import (
	"strings"
	"testing"
)

// Fourth pass 2026-12-29d: scrub's label list never
// learned the code/phrase/cookie labels reportlint,
// signals and differ redact, so resetCode=<secret> (and
// kin) shipped verbatim in a client report; and duplicate
// lines differing only by a newline rendered as the same
// inline row twice (inline folds \n to a space) although
// the duplicate key compared the raw newline.
func TestScrubSecretLabelsAndNewlineDuplicates20261229d(t *testing.T) {
	secret := strings.Repeat("aB3x", 8)
	for _, label := range []string{
		"resetCode", "reset_code", "twoFactorCode", "securityCode",
		"mnemonicPhrase", "mnemonic", "privateExponent", "pinCode",
		"setCookie", "passphrase", "passcode", "recoveryCode",
		"backupCode", "confirmationCode", "verificationCode",
		"otpCode", "seedPhrase", "accessCode", "activationCode",
		"unlockCode", "inviteCode", "pairingCode", "totpCode",
		"authenticatorCode", "derivedKey", "rootKey", "backupKey",
		"vaultKey", "connectionString",
	} {
		for _, in := range []string{
			label + "=" + secret,
			`{"` + label + `":"` + secret + `"}`,
		} {
			if got := scrub(in); strings.Contains(got, secret) {
				t.Errorf("scrub(%q) leaked: %q", in, got)
			}
		}
	}
	// Controls: metadata/prose lookalikes stay readable.
	for _, in := range []string{
		"statusCode=200", "countryCode=PK", "resetHint=first-pet",
		"passphrase policy is documented for operators.",
		"derivedKeyCount=3",
	} {
		if got := scrub(in); got != in {
			t.Errorf("scrub(%q) = %q, want unchanged", in, got)
		}
	}

	tel := &TelemetrySummary{Total: 3, Violations: 2, ReadViolations: 2,
		ExpectedOwn: 1, DistinctReaders: 1, DistinctOwners: 1,
		ViolationLines: []string{"row one", "row\none"}}
	if out := Markdown(Report{Telemetry: tel}); !strings.Contains(out, "Telemetry summary omitted") {
		t.Errorf("newline-duplicate telemetry lines rendered:\n%s", out)
	}
	cov := &CoverageSummary{Planned: 2, Untested: 2,
		UntestedRows: []string{"GET /api/notes/{id} owner=alice as=bob",
			"GET /api/notes/{id}\nowner=alice as=bob"}}
	if out := Markdown(Report{Coverage: cov}); !strings.Contains(out, "Coverage summary omitted") {
		t.Errorf("newline-duplicate untested rows rendered:\n%s", out)
	}
	// Controls: distinct lines still render.
	tel.ViolationLines = []string{"row one", "row two"}
	if out := Markdown(Report{Telemetry: tel}); !strings.Contains(out, "row two") {
		t.Errorf("valid telemetry no longer renders:\n%s", out)
	}
}
