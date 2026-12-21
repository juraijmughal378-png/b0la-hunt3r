package bfla

import (
	"errors"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Extra wave 7: glued auth header names, scheme/quoted
// shared-credential spellings, reserved-label case
// variants, state-mode unauthenticated server-error
// control, and trace redaction overlap / header-name
// injection.

func TestWave7GluedAuthShapedNames(t *testing.T) {
	for _, name := range []string{
		"secretKey", "passwordHash", "credentialValue",
		"tokenValue", "userPassword", "adminRole",
		"x-pwd", "passcode", "authHeader",
	} {
		if !authShaped(name) {
			t.Errorf("authShaped(%q) = false, want true", name)
		}
	}
	// Lookalikes stay ordinary recorded headers.
	for _, name := range []string{
		"author", "secretary", "tokenizer", "monkey",
		"authority", "x-author-id",
	} {
		if authShaped(name) {
			t.Errorf("authShaped(%q) = true, want false", name)
		}
	}
}

func TestWave7SharedCredentialSchemeSpellings(t *testing.T) {
	_, srv, _, _ := setup(t)
	raw := strings.TrimPrefix(authValue("admin"), "Bearer ")
	cases := []struct {
		name    string
		headers map[string]string
		cookies map[string]string
	}{
		{"token scheme", map[string]string{"Authorization": "Token " + raw}, nil},
		{"basic scheme raw elsewhere", map[string]string{"X-Api-Key": raw}, nil},
		{"quoted cookie", nil, map[string]string{"session": `"` + raw + `"`}},
		{"glued header name", map[string]string{"secretKey": authValue("admin")}, nil},
	}
	for _, tc := range cases {
		in := hardeningInput(srv)
		if tc.name == "basic scheme raw elsewhere" {
			in.Admin.AuthHeaders = map[string]string{"Authorization": "Basic " + raw}
		}
		in.Low.AuthHeaders = tc.headers
		in.Low.Cookies = tc.cookies
		if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: shared credential accepted: %v", tc.name, err)
		}
	}
}

func TestWave7ReservedLabelCaseVariantRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	for _, label := range []string{"Unauthenticated", "UNAUTHENTICATED", "Verify-Action-Recorded"} {
		in := hardeningInput(srv)
		in.Low.Label = label
		if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("reserved label %q accepted: %v", label, err)
		}
	}
}

func TestWave7StateUnauthServerErrorControl(t *testing.T) {
	base := RunObservation{
		AdminLabel: "admin", LowLabel: "low", Method: "POST",
		ProofKind: ProofState, ProofHash: "abc", BaselineOK: true,
		Low: legObs{Status: 200, EffectPresent: true},
	}
	// Unauthenticated leg crashed (5xx) with no effect:
	// public access cannot be ruled out, mirroring the
	// response-proof control rule.
	obs := base
	obs.Unauth = legObs{Status: 500}
	if d := JudgeRun(obs); d.Verdict == oracle.Confirmed || d.Rule != RuleControlFailed {
		t.Fatalf("state unauth 500 confirmed: %+v", d)
	}
	// Unauthenticated refusal/redirect with readable
	// no-effect verify stays a clean control.
	for _, status := range []int{302, 401, 403} {
		obs.Unauth = legObs{Status: status}
		if d := JudgeRun(obs); d.Verdict != oracle.Confirmed {
			t.Fatalf("state unauth %d no effect: %+v", status, d)
		}
	}
}

func TestWave7TraceRedactionOverlapAndHeaderName(t *testing.T) {
	proof := "admin-only-private-value"
	// A shorter redact value that is a substring of the
	// proof must not break the longer mask and leak the
	// remainder.
	p := &probe{res: Result{RedactValues: []string{"private", proof}}}
	if got := p.redact("leak " + proof + " end"); strings.Contains(got, "admin-only") ||
		strings.Contains(got, "-value") {
		t.Fatalf("overlapping redaction leaked remainder: %q", got)
	}
	// Header names are printed in traces: a name carrying
	// the proof, or a newline forging a trace line, must
	// be masked/folded.
	trace := p.traceOf(replay.Result{
		Exchange: models.Exchange{Status: 200},
		Trace: replay.Trace{Method: "GET", URL: "http://127.0.0.1/x",
			RequestHeaders: map[string]string{
				proof:                     "v",
				"X-Note\n> forged: yes":   "v",
				"X-Note\r\n< forged: yes": "v",
			}},
	})
	if strings.Contains(trace, proof) {
		t.Fatalf("proof leaked via header name:\n%s", trace)
	}
	for _, line := range strings.Split(trace, "\n") {
		if strings.HasPrefix(line, "> forged:") || strings.HasPrefix(line, "< forged:") {
			t.Fatalf("header name forged a trace line:\n%s", trace)
		}
	}
}
