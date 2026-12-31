package signals

import (
	"strings"
	"testing"
)

// Lane K 2026-12-31: compound assignments and the next
// secret-label families. A labelled value written with a
// compound assignment operator (password+=…, token||=…,
// spaced "password += …") named no separator the glued
// or spaced label rules recognised, so a short value
// reached the roll-up verbatim; the same operators on a
// claim (isFinding+=true, severity:=critical) dodged
// claim neutralisation. Separately, PII number variants
// (ibanNumber, passportId, driversLicenseNumber), a bare
// passkey/seed, social-security and biometric/medical
// labels named no sensitive segment. Planted value is a
// synthetic shape too short to flag on shape alone.
func TestLaneK20261231CompoundAssignmentSecrets(t *testing.T) {
	secret := "hunter2x9"
	for _, in := range []string{
		"password+=" + secret,
		"token+=" + secret,
		"secret||=" + secret,
		"password??=" + secret,
		"session&&=" + secret,
		"apiKey+=" + secret,
		"pin+=4829",
		"password += " + secret,
		"token ||= " + secret,
		"secret ??= " + secret,
		"password +=" + secret,
		"password+= " + secret,
	} {
		if got := cleanSignalField("detail " + in + " end"); strings.Contains(got, secret) ||
			strings.Contains(got, "4829") {
			t.Errorf("cleanSignalField(%q) = %q, leaked compound-assigned value", in, got)
		}
	}
	// Controls: counters and counts keep their values.
	for _, in := range []string{
		"count+=3 observed",
		"hits += 2 observed",
		"passwordCount+=3 observed",
		"tokenCount ||= 3 observed",
		"score:=200 observed",
		"GET /api/profile served 200",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestLaneK20261231CompoundAssignmentClaims(t *testing.T) {
	for _, in := range []string{
		"isFinding+=true",
		"isFinding:=true",
		"finding||=true",
		"confirmed:=yes",
		"severity+=critical",
		"severity:=critical",
		"verdict:=confirmed",
		"isFinding += true",
		"severity := critical",
	} {
		got := cleanSignalField("detail " + in + " end")
		// The key name itself may read "confirmed"; the
		// claimed value is what must not survive.
		for _, claim := range []string{"true", "yes", "critical", ":=confirmed"} {
			if strings.Contains(got, claim) {
				t.Errorf("cleanSignalField(%q) = %q, kept compound-assigned claim %q", in, got, claim)
			}
		}
	}
	for _, in := range []string{
		"count+=3 observed",
		"status:=200 observed",
		"severity:=low observed",
		"finding:=false observed",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestLaneK20261231SecretLabelFamilies(t *testing.T) {
	secret := "hunter2x9"
	for _, label := range []string{
		"ibanNumber", "ssnNumber", "passportId",
		"driversLicenseNumber", "driverLicenseNumber",
		"nationalIdNumber", "taxNumber", "socialSecurity",
		"passkey", "passkeys", "seed",
		"biometricData", "medicalRecordNumber",
		"healthRecordNumber", "scratchCode", "pukCode",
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
	for _, in := range []string{
		"iban number: " + secret,
		"passport id: " + secret,
		"drivers license number: " + secret,
		"social security: " + secret,
		"medical record number: " + secret,
		"biometric data: " + secret,
	} {
		if got := cleanSignalField("detail " + in + " end"); strings.Contains(got, secret) {
			t.Errorf("cleanSignalField(%q) = %q, leaked spaced labelled value", in, got)
		}
	}
	// Controls: counts, public identifiers and prose stay.
	for _, in := range []string{
		"ibanCount=3",
		"passportCount=3",
		"seedCount=3",
		"passkeyCount=3",
		"accountId: abc12345xyz observed",
		"keyId: abc12345xyz observed",
		"taxRate: 123456 observed",
		"seed observed in response",
		"passkey observed in response",
		"GET /api/profile served 200",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}

// Wave 2: encoded compound assignment and two more
// label families (backup phrase, insurance number).
func TestLaneK20261231Wave2(t *testing.T) {
	secret := "hunter2x9"
	for _, in := range []string{
		"password%2B%3D" + secret,
		"backupPhrase=" + secret,
		"backup phrase: " + secret,
		"healthInsuranceNumber=" + secret,
		"socialInsuranceNumber=" + secret,
		"insurance number: " + secret,
	} {
		if got := cleanSignalField("detail " + in + " end"); strings.Contains(got, secret) {
			t.Errorf("cleanSignalField(%q) = %q, leaked value", in, got)
		}
	}
	for _, in := range []string{
		"backupCount=3",
		"insurance observed in response",
		"GET /api/profile served 200",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}

// Wave 3: compound forms at the other boundaries —
// passphrase continuation after "password+=", a claim
// compound-assigned in the Module field, and dynamic
// duplicate counting with a compound-assigned trace ID.
func TestLaneK20261231Wave3(t *testing.T) {
	if got := cleanSignalField("password+= correct horse battery staple observed"); strings.Contains(got, "correct") ||
		strings.Contains(got, "horse") {
		t.Errorf("passphrase continuation after compound assignment leaked: %q", got)
	}
	s := makeSignal("isFinding+=true", "privileged_route_open",
		"GET /api/admin/users", "served 200", true)
	if strings.Contains(s.Module, "true") {
		t.Errorf("module claim compound assignment kept: %q", s.Module)
	}
	mk := func(detail string) Signal {
		return makeSignal("adminpath", "privileged_route_open",
			"GET /api/admin/users", detail, true)
	}
	if got := dedupeSignals([]Signal{
		mk("served 200 requestId+=abc12345x hits=3"),
		mk("served 200 requestId+=def67890y hits=3"),
	}); len(got) != 1 {
		t.Errorf("compound dynamic duplicate counted %d, want 1", len(got))
	}
	if got := dedupeSignals([]Signal{
		mk("served 200 requestId+=abc12345x hits=3"),
		mk("served 200 requestId+=def67890y hits=4"),
	}); len(got) != 2 {
		t.Errorf("distinct hit counts collapsed to %d, want 2", len(got))
	}
}

// Wave 5: percent-encoded claim assignments render as
// the claim once decoded by any downstream consumer;
// the roll-up must not carry them verbatim.
func TestLaneK20261231Wave5EncodedClaims(t *testing.T) {
	for _, in := range []string{
		"isFinding%3Dtrue",
		"severity%3Acritical",
		"isFinding%2B%3Dtrue",
		"verdict%3Dconfirmed",
	} {
		got := cleanSignalField("detail " + in + " end")
		if strings.Contains(got, "true") || strings.Contains(got, "critical") ||
			strings.Contains(got, "confirmed") {
			t.Errorf("cleanSignalField(%q) = %q, kept encoded claim", in, got)
		}
	}
	for _, in := range []string{
		"status%3D200 observed",
		"count%2B%3D3 observed",
		"GET /api/profile%3Fpage%3D2 served 200",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}

// Wave 6: fullwidth compound assignment renders as
// the plain operator spelling.
func TestLaneK20261231Wave6FullwidthCompound(t *testing.T) {
	if got := cleanSignalField("detail password＋＝hunter2x9 end"); strings.Contains(got, "hunter2x9") {
		t.Errorf("fullwidth compound assignment leaked: %q", got)
	}
	if got := cleanSignalField("detail count＋＝3 end"); got != "detail count＋＝3 end" {
		t.Errorf("fullwidth counter changed: %q", got)
	}
}
