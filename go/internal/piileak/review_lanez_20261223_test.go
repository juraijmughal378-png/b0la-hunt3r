package piileak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane Z adversarial review (2026-12-23): provider shapes
// riding in as identity/field/template printed verbatim,
// descriptor/empty secret fields loud, recovery-code
// fields missed, +1 (555) phone shape missed. All values
// are runtime-built fakes.
var laneZShapes = []string{
	"AKIA" + strings.Repeat("Z", 16),
	"AIza" + strings.Repeat("Z", 35),
	"whsec_" + strings.Repeat("z", 20),
	"npm_" + strings.Repeat("z", 36),
	"hf_" + strings.Repeat("z", 34),
	"gsk_" + strings.Repeat("z", 40),
	"sk-" + strings.Repeat("z", 20),
}

func TestLaneZProviderShapesNeverPrint(t *testing.T) {
	for _, shape := range laneZShapes {
		entries := Analyze([]models.Exchange{
			ex(shape, "GET",
				"https://api.example.test/users/"+shape, 200,
				`{"password_`+shape+`":"x","email":"a@b.co"}`),
		})
		for _, e := range entries {
			joined := e.Template + "|" + e.Field + "|" +
				strings.Join(e.Identities, ",") + "|" + e.Detail()
			if strings.Contains(strings.ToLower(joined),
				strings.ToLower(shape)) {
				t.Errorf("shape %s... printed in %+v detail %q",
					shape[:6], e, e.Detail())
			}
		}
		hand := Entry{Verdict: VerdictSecretField,
			Field: "password_" + shape, Identities: []string{shape},
			Hits: 1, Statuses: []int{200}}
		if strings.Contains(strings.ToLower(hand.Detail()),
			strings.ToLower(shape)) {
			t.Errorf("hand-built detail printed shape %s...: %q",
				shape[:6], hand.Detail())
		}
	}
}

func TestLaneZDescriptorAndEmptySecretQuiet(t *testing.T) {
	quiet := []string{
		`{"apiKeyId":"x"}`, `{"api_key_prefix":"sk-"}`,
		`{"ssnLast4":"6789"}`, `{"password":""}`,
		`{"password":null}`, `{"password":"********"}`,
	}
	for _, body := range quiet {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/me", 200, body)})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("body %s loud entry %+v, want quiet", body, e)
			}
		}
		if len(entries) == 0 {
			t.Errorf("body %s dropped entirely, want quiet inventory", body)
		}
	}
	// Controls: real material stays loud, including a
	// numeric OTP and a container-held password.
	loud := []string{
		`{"password":"hunter2"}`, `{"otp":123456}`,
		`{"password":{"hash":"x"}}`, `{"nationalId":"x"}`,
	}
	for _, body := range loud[:3] {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/me", 200, body)})
		found := false
		for _, e := range entries {
			found = found || e.Loud
		}
		if !found {
			t.Errorf("body %s not loud: %+v", body, entries)
		}
	}
	// nationalId is a personal-data field, not a secret
	// descriptor: it must still inventory.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/me", 200, loud[3])})
	if len(entries) != 1 || entries[0].Verdict != VerdictPIIField {
		t.Errorf("nationalId entries = %+v, want one PII field", entries)
	}
}

func TestLaneZRecoveryAndVerificationCodesSecret(t *testing.T) {
	for _, body := range []string{
		`{"backupCodes":["AAAA-BBBB"]}`,
		`{"recovery_code":"x"}`,
		`{"verificationCode":"123456"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/me", 200, body)})
		found := false
		for _, e := range entries {
			found = found || (e.Verdict == VerdictSecretField && e.Loud)
		}
		if !found {
			t.Errorf("body %s not a loud secret field: %+v", body, entries)
		}
	}
}

func TestLaneZPhoneParenthesisedCountryCode(t *testing.T) {
	if shape, _ := valueShape("+1 (555) 123-4567"); shape != "phone" {
		t.Errorf("+1 (555) shape = %q, want phone", shape)
	}
	// Controls stay quiet.
	for _, v := range []string{"192.168.001.001", "2026-12-23", "12345"} {
		if shape, _ := valueShape(v); shape == "phone" {
			t.Errorf("value %q misread as phone", v)
		}
	}
}
