package sarif

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Wave4 (extra, 2026-12-20): encoded/lookalike labels,
// missing credential labels and property keys, quoted
// passphrases, protocol-relative URLs, PGP blocks,
// validated payment/identity numbers and bounded
// hand-built logs.
func TestWave4SecretsNeverInOutput(t *testing.T) {
	secret := "hunter2secret99"
	details := []string{
		"pass\u2800word=" + secret,
		"%70assword=" + secret,
		"&#112;assword=" + secret,
		`\u0070assword=` + secret,
		"otp=847291 pin=4829 cvv=731 signature=Ab3dEf6hIjKl",
		"x-signature: Ab3dEf6hIjKlMnOp",
		"Token Ab3dEf6hIjKlMnOpQrStUv",
		"ASIA1234567890ABCDEF",
		"//user:pass99@host.example/x?signature=Ab3dEf6hIjKl",
		`password="correct horse battery staple99"`,
		"password is " + secret,
		"user:pass99@localhost/db",
		"-----BEGIN PGP PRIVATE KEY BLOCK----- abcDEF123456 -----END PGP PRIVATE KEY BLOCK-----",
		"p\u0430ssword=" + secret,
		"\U0001d429\U0001d41a\U0001d42c\U0001d42c\U0001d430\U0001d428\U0001d42b\U0001d41d=" + secret,
		"card 4111 1111 1111 1111 ssn 123-45-6789 iban DE89370400440532013000",
		"call tel:+923001234567 now",
		"passphrase=correct-horse-battery99",
		"signing_key=Ab3dEf6hIjKlMnOp",
	}
	banned := []string{secret, "847291", "4829", "Ab3dEf6hIjKl",
		"ASIA1234567890ABCDEF", "pass99", "correct horse",
		"abcDEF123456", "4111 1111", "123-45-6789",
		"DE89370400440532013000", "923001234567",
		"correct-horse-battery99"}
	for _, detail := range details {
		data, err := BuildSignalLog([]SignalInput{
			{Module: "m", Verdict: "v", Subject: "GET /x", Detail: detail},
		}).Marshal()
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		for _, b := range banned {
			if strings.Contains(string(data), b) {
				t.Errorf("detail %q leaked %q:\n%s", detail, b, data)
			}
		}
	}
	manual := &Log{Runs: []Run{{Results: []Result{{
		RuleID: "CUSTOM", Level: "warning",
		Message: Text{"result"},
		Properties: map[string]any{
			"otp": "847291", "pin": 4829, "cvv": "731",
			"signature": "Ab3dEf6hIjKl", "passphrase": secret,
			"pass\u2800word": secret, "signingKey": secret,
		},
	}}}}}
	data, err := manual.Marshal()
	if err != nil {
		t.Fatalf("Marshal manual: %v", err)
	}
	for _, b := range []string{secret, "847291", "4829", "Ab3dEf6hIjKl"} {
		if strings.Contains(string(data), b) {
			t.Errorf("property leaked %q:\n%s", b, data)
		}
	}
}

func TestWave4OrdinaryProsePreserved(t *testing.T) {
	out := cleanFreeText("the password field was returned for bob; "+
		"order 4111 1111 1111 1112; see community/api/v2/posts/42", 2048)
	for _, want := range []string{"the password field was returned for bob",
		"4111 1111 1111 1112", "community/api/v2/posts/42"} {
		if !strings.Contains(out, want) {
			t.Errorf("ordinary prose %q lost: %q", want, out)
		}
	}
}

func TestWave4HandBuiltLogBounded(t *testing.T) {
	results := make([]Result, 0, maxResultsPerRun+5)
	for i := 0; i < maxResultsPerRun+5; i++ {
		results = append(results, Result{
			RuleID: "CUSTOM", Level: "note",
			Message: Text{fmt.Sprintf("result %d", i)},
		})
	}
	rules := make([]Rule, 0, maxRulesPerRun+5)
	for i := 0; i < maxRulesPerRun+5; i++ {
		rules = append(rules, Rule{ID: fmt.Sprintf("RULE_%d", i)})
	}
	log := &Log{Runs: []Run{{
		Tool:    Tool{Driver: Driver{Rules: rules}},
		Results: results,
	}}}
	data, err := log.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var decoded Log
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if got := len(decoded.Runs[0].Results); got != maxResultsPerRun {
		t.Errorf("results = %d, want cap %d", got, maxResultsPerRun)
	}
	if got := len(decoded.Runs[0].Tool.Driver.Rules); got > maxRulesPerRun {
		t.Errorf("rules = %d, want <= cap %d", got, maxRulesPerRun)
	}
	declared := map[string]bool{}
	for _, r := range decoded.Runs[0].Tool.Driver.Rules {
		declared[r.ID] = true
	}
	if !declared["CUSTOM"] {
		t.Error("rule referenced by kept results was dropped by the cap")
	}
}
