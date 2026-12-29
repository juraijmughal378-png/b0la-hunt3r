package models

import (
	"strings"
	"testing"
)

// Review 2026-12-29b (lane AA): credential phrases under
// digit-suffixed and compound labels (password1, apiKey1,
// confirmationCode, recoveryPhrase, masterSeed, hmacKey)
// leaked through Identity.String; the differ already
// masks these spellings in bodies.
func TestReview20261229bCredentialPhraseLabelVariants(t *testing.T) {
	secret := strings.Repeat("correcthorse", 2)
	for _, label := range []string{
		"password1=" + secret,
		"apiKey1: " + secret,
		"confirmationCode: " + secret,
		"recoveryPhrase: " + secret,
		"masterSeed=" + secret,
		"hmacKey: " + secret,
		"deployKey=" + secret,
		`"gpgKey":"` + secret + `"`,
	} {
		id := Identity{Label: label, Role: RoleUser}
		if got := id.String(); strings.Contains(got, secret) {
			t.Errorf("Identity.String() leaked %q: %q", label, got)
		}
	}
	// Positive control: ordinary label survives.
	id := Identity{Label: "alice (seedCount: 3)", Role: RoleUser}
	if got := id.String(); !strings.Contains(got, "alice") {
		t.Errorf("Identity.String() mangled ordinary label: %q", got)
	}
}
