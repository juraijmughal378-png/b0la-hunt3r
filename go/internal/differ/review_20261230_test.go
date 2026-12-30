package differ

import (
	"fmt"
	"strings"
	"testing"
)

// Review 2026-12-30 (lane B): compound secret names were
// masked as JSON fields (segment matching) but leaked as
// XML element text, where only exact element names were
// listed — <masterPassword>, <otpSecret> and
// <passwordResetToken> republished the credential in
// normalised output and diff excerpts. The same compounds
// with a value/hash/pem tail leaked in text assignments.
func TestReview20261230CompoundSecretNamesMaskedEverywhere(t *testing.T) {
	secret := "s3cr3t-value-9f8e7d6c5b"
	for _, body := range []string{
		"<masterPassword>" + secret + "</masterPassword>",
		"<dbPassword>" + secret + "</dbPassword>",
		"<currentPassword>" + secret + "</currentPassword>",
		"<otpSecret>" + secret + "</otpSecret>",
		"<sharedSecret>" + secret + "</sharedSecret>",
		"<webhookSecret>" + secret + "</webhookSecret>",
		"<privateToken>" + secret + "</privateToken>",
		"<passwordResetToken>" + secret + "</passwordResetToken>",
		"<sshPrivateKey>" + secret + "</sshPrivateKey>",
		"<passwordHash>" + secret + "</passwordHash>",
		"<clientSecretValue>" + secret + "</clientSecretValue>",
		"<authTokenValue>" + secret + "</authTokenValue>",
		"<credentialValue>" + secret + "</credentialValue>",
		"<x:masterPassword>" + secret + "</x:masterPassword>",
		`<masterPassword version="1">` + secret + "</masterPassword>",
		"<masterPassword><![CDATA[" + secret + "]]></masterPassword>",
		`{"note":"<masterPassword>` + secret + `</masterPassword>"}`,
		"passwordHash=" + secret,
		"passwordValue=" + secret,
		"password_hash=" + secret,
		"password_salt=" + secret,
		"clientSecretValue=" + secret,
		"authTokenValue=" + secret,
		"accessTokenValue=" + secret,
		"credentialValue=" + secret,
		"privateKeyPem=" + secret,
		"mnemonic_seed=" + secret,
		"recovery_seed=" + secret,
		`{"recoverySeed":"` + secret + `"}`,
		"<recoverySeed>" + secret + "</recoverySeed>",
	} {
		if got := NormalizeBody(body); strings.Contains(got, secret) {
			t.Errorf("NormalizeBody(%q) leaked the secret: %q", body, got)
		}
	}
	// Controls: metadata about a secret stays content in
	// every shape.
	for _, body := range []string{
		"<secretQuestion>first pet</secretQuestion>",
		"<tokenType>Bearer</tokenType>",
		"<passwordHint>first pet</passwordHint>",
		"token_type=Bearer",
		"secret_question=pet",
	} {
		if got := NormalizeBody(body); got != body {
			t.Errorf("NormalizeBody(%q) = %q, want unchanged", body, got)
		}
	}
}

// Review 2026-12-30 (lane B): private/account-state
// counters (salary, admin, permission, role, owner,
// order, transaction, payment, invoice, document,
// notification counts) were masked as volatile *_count
// engagement noise, so two different accounts' state
// compared equal.
func TestReview20261230PrivateCountersStayDifferent(t *testing.T) {
	for _, key := range []string{
		"salary_count", "admin_count", "permission_count",
		"role_count", "owner_count", "private_count",
		"secret_count", "order_count", "transaction_count",
		"payment_count", "invoice_count", "document_count",
		"notification_count",
	} {
		a := fmt.Sprintf(`{"%s":1}`, key)
		b := fmt.Sprintf(`{"%s":99}`, key)
		if Diff(a, b).Equal {
			t.Errorf("Diff(%s, %s) equal, want different", a, b)
		}
	}
	// Controls: engagement counters still rotate.
	for _, key := range []string{
		"view_count", "like_count", "comment_count",
		"follower_count", "member_count",
	} {
		a := fmt.Sprintf(`{"%s":1}`, key)
		b := fmt.Sprintf(`{"%s":99}`, key)
		if !Diff(a, b).Equal {
			t.Errorf("Diff(%s, %s) different, want equal", a, b)
		}
	}
}

// Review 2026-12-30 (lane B): learned-variance refused
// private paths by a hint list that missed memo, dob,
// income, iban, passport, diagnosis, latitude, bank,
// insurance, hidden and credential fields — varying
// baselines taught it to call a foreign value equivalent.
func TestReview20261230VarianceRefusesPrivateFields(t *testing.T) {
	for _, field := range []string{
		"memo", "dob", "income", "iban", "passportNumber",
		"diagnosis", "latitude", "bankAccount",
		"insurancePolicy", "hiddenField", "credentialValue",
		"pinCode", "medicalRecord", "prescription",
	} {
		bodies := []string{
			fmt.Sprintf(`{"%s":"alpha-private-1","id":42}`, field),
			fmt.Sprintf(`{"%s":"beta-private-2","id":42}`, field),
			fmt.Sprintf(`{"%s":"gamma-private-3","id":42}`, field),
		}
		prof, err := LearnVariance(bodies)
		if err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		foreign := fmt.Sprintf(`{"%s":"foreign-private-9","id":42}`, field)
		eq, _, err := prof.Equivalent(bodies[0], foreign)
		if err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		if eq {
			t.Errorf("%s: foreign value judged equivalent (volatile %v)", field, prof.VolatilePaths)
		}
	}
	// Control: genuine rotation is still learned.
	bodies := []string{
		`{"requestId":"req-aaa","id":42}`,
		`{"requestId":"req-bbb","id":42}`,
		`{"requestId":"req-ccc","id":42}`,
	}
	prof, err := LearnVariance(bodies)
	if err != nil {
		t.Fatal(err)
	}
	eq, diffs, err := prof.Equivalent(bodies[0], `{"requestId":"req-ddd","id":42}`)
	if err != nil || !eq {
		t.Errorf("requestId rotation: eq=%v diffs=%v err=%v, want equivalent", eq, diffs, err)
	}
}
