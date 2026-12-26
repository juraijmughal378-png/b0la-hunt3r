package signals

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Adversarial roll-up honesty review (2026-12-26, wave 3
// lane): grouped/spaced PII, separator-word and two-word
// labels, homoglyph/fullwidth/combining labels, encoded
// label separators, marker spellings, punct-wrapped and
// assignment disguised verdicts, forged roll-up markers,
// whitespace/loudness duplicate inflation, and the
// module/verdict fields bypassing the cleaning boundary.
// All planted values are synthetic test shapes.

func TestReview20261226GroupedPIINeverLeaks(t *testing.T) {
	for _, tc := range []struct{ in, secret string }{
		{"card 4111 1111 1111 1111 end", "4111 1111 1111 1111"},
		{"amex 3782 822463 10005 end", "3782 822463 10005"},
		{"ssn 123 45 6789 end", "123 45 6789"},
		{"iban DE89 3704 0044 0532 0130 00 end", "DE89 3704 0044 0532 0130 00"},
		{"iban DE89370400440532013000 end", "DE89370400440532013000"},
		{"iban GB29NWBK60161331926819 end", "GB29NWBK60161331926819"},
		{"phone +1-415-555-0132 end", "+1-415-555-0132"},
		{"phone +1 415 555 0132 end", "415 555 0132"},
		{"iban de89 3704 0044 0532 0130 00 end", "de89 3704 0044"},
		{"card 4111\u00a01111\u00a01111\u00a01111 end", "4111"},
	} {
		got := cleanSignalField(tc.in)
		if strings.Contains(got, tc.secret) || !strings.Contains(got, "{redacted}") {
			t.Errorf("cleanSignalField(%q) = %q, want grouped value redacted", tc.in, got)
		}
	}
	// Invalid checksums and ordinary grouped numbers are
	// not PII shapes and stay byte-identical.
	for _, in := range []string{
		"card 4111 1111 1111 1112 end",
		"iban DE00 3704 0044 0532 0130 00 end",
		"build 1234 56 7890 notes",
		"order 4111 2222 shipped",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestReview20261226SeparatorAndTwoWordLabels(t *testing.T) {
	for _, in := range []string{
		"password - hunter2x9",
		"password -> hunter2x9",
		"password => hunter2x9",
		"password | hunter2x9",
		"password : hunter2x9",
		"token = abc12345",
		"pin =4829",
		"otp - 847291",
		"private key: abc12345XYZ",
		"private key : abc12345XYZ",
		"secret key abc12345XYZ",
		"signing key: abc12345XYZ",
		"key: abc12345XYZ9",
		"marker: abc12345XYZ9",
	} {
		got := cleanSignalField(in)
		for _, secret := range []string{"hunter2x9", "abc12345", "4829", "847291"} {
			if strings.Contains(got, secret) {
				t.Errorf("cleanSignalField(%q) = %q, leaked %q", in, got, secret)
			}
		}
		if !strings.Contains(got, "{redacted}") {
			t.Errorf("cleanSignalField(%q) = %q, want redaction", in, got)
		}
	}
	for _, in := range []string{
		"password - reset required",
		"private key missing",
		"secret key policy",
		"key: {id} template",
		"sort_key: created_at",
		"marker: observed in response",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestReview20261226FoldedAndEncodedLabels(t *testing.T) {
	for _, in := range []string{
		"pаssword: hunter2x9", // Cyrillic а
		"tоken: abc12345",     // Cyrillic о
		"ｐａｓｓｗｏｒｄ： hunter2x9", // fullwidth label+colon
		"pa\u0301ssword: hunter2x9",
		"password&#58;hunter2x9",
		"password%3Ahunter2x9",
		"token%3Dabc12345xyz",
		"token&#61;abc12345xyz",
		"pass&#119;ord: hunter2x9",
		"pass%77ord: hunter2x9",
		"otp code: 847291",
		"verification code: 847291",
	} {
		got := cleanSignalField(in)
		for _, secret := range []string{"hunter2x9", "abc12345", "847291"} {
			if strings.Contains(got, secret) {
				t.Errorf("cleanSignalField(%q) = %q, leaked %q", in, got, secret)
			}
		}
	}
}

func TestReview20261226PassphraseContinuation(t *testing.T) {
	got := cleanSignalField("password: correct horse battery staple end")
	for _, word := range []string{"correct", "horse", "battery", "staple"} {
		if strings.Contains(got, word) {
			t.Errorf("passphrase leaked %q: %q", word, got)
		}
	}
	// Prose after a labelled value stops the continuation.
	if got := cleanSignalField("password: hunter2x9 was observed"); !strings.Contains(got, "was observed") {
		t.Errorf("prose after labelled value lost: %q", got)
	}
}

func TestReview20261226MarkerSpellings(t *testing.T) {
	for _, in := range []string{
		"canary_hunter2x9zz marker",
		"b0la-marker-01234567",
		"sentinel-0123456789abcdef",
		"evidence_sentinel_0123456789abcdef",
	} {
		if got := cleanSignalField("detail " + in + " end"); strings.Contains(got, in) {
			t.Errorf("marker %q leaked: %q", in, got)
		}
	}
	for _, in := range []string{"canary token observed", "evidence-marker noted", "sentinel value checked"} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestReview20261226DisguisedVerdicts(t *testing.T) {
	for in, banned := range map[string]string{
		"(CONFIRMED) finding":     "CONFIRMED",
		"**CONFIRMED** finding":   "CONFIRMED",
		"CONFIRMED! finding":      "CONFIRMED",
		"[CONFIRMED] finding":     "CONFIRMED",
		"verdict=CONFIRMED":       "CONFIRMED",
		"status=confirmed":        "confirmed",
		"finding=true":            "finding=true",
		"finding: true":           "finding: true",
		"is_finding: yes":         "is_finding: yes",
		"loud=true":               "loud=true",
		"loud: true":              "loud: true",
		"severity=critical":       "severity=critical",
		"severity: critical":      "severity: critical",
		"[critical] issue":        "[critical]",
		"CRITICAL issue":          "CRITICAL",
		"confirmed: yes":          "confirmed: yes",
		"verified: yes":           "verified: yes",
		"ＣＯＮＦＩＲＭＥＤ finding":       "ＣＯＮＦＩＲＭＥＤ",
		"CОNFIRMED finding":       "CОNFIRMED", // Cyrillic О
		"! [adminpath] /admin x":  "[adminpath]",
		"[adminpath] /admin open": "[adminpath]",
		"CONFIRMED_FINDING here":  "CONFIRMED",
		"isFinding = true":        "isFinding = true",
		"finding : true":          "finding : true",
	} {
		if got := cleanSignalField(in); strings.Contains(got, banned) {
			t.Errorf("cleanSignalField(%q) = %q, still claims %q", in, got, banned)
		}
	}
	for _, in := range []string{
		"status: observed",
		"severity: high",
		"critical path analysis",
		"confirmed by oracle later",
		"finding count is 3",
		"[note] observed in response",
		"not_confirmed shape",
		"password-reset-confirmation",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestReview20261226DedupeInflation(t *testing.T) {
	base := Signal{Module: "adminpath", Verdict: "privileged_route_open",
		Subject: "GET /admin", Detail: "served 2xx", Loud: true}
	quiet := base
	quiet.Loud = false
	spaced := base
	spaced.Subject = "GET  /admin "
	spaced.Detail = "served  2xx"
	distinct := base
	distinct.Subject = "GET /admin/users"
	got := dedupeSignals([]Signal{base, quiet, spaced, distinct, base})
	if len(got) != 2 {
		t.Fatalf("dedupeSignals = %+v, want loud base + distinct only", got)
	}
	if !got[0].Loud {
		t.Errorf("kept duplicate lost loudness: %+v", got[0])
	}
	if summary := Summary(got); summary != "2 signal(s), 2 loud" {
		t.Errorf("Summary(deduped) = %q", summary)
	}
}

func TestReview20261226ModuleVerdictBoundary(t *testing.T) {
	s := makeSignal("adminpath\n! [x]", "CONFIRMED", "GET /admin", "password: hunter2x9", true)
	if strings.ContainsAny(s.Module, "\n") || strings.Contains(s.Verdict, "CONFIRMED") ||
		strings.Contains(s.Detail, "hunter2x9") {
		t.Errorf("makeSignal bypassed boundary: %+v", s)
	}
	// Normal module/verdict spellings pass byte-identical
	// so remediation lookup and rule IDs are unchanged.
	s = makeSignal("adminpath", "privileged_route_open", "GET /admin", "served", true)
	if s.Module != "adminpath" || s.Verdict != "privileged_route_open" {
		t.Errorf("normal signal altered: %+v", s)
	}
}

func TestReview20261226CollectPositiveControl(t *testing.T) {
	signals := Collect([]models.Exchange{
		ex("alice", "GET", "http://lab/api/admin/users", 200, `[]`),
		ex("alice", "GET", "http://lab/api/profile", 200, `{"id":1,"email":"a@x"}`),
		ex("bob", "GET", "http://lab/api/profile", 200, `{"id":2}`),
	}, nil)
	if len(signals) != 3 || !signals[0].Loud || signals[0].Module != "adminpath" {
		t.Fatalf("normal roll-up changed: %+v", signals)
	}
	for _, s := range signals {
		if Remediation(s.Module, s.Verdict) == "" {
			t.Errorf("signal without remediation: %+v", s)
		}
	}
}
