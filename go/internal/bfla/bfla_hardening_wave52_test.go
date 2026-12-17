package bfla

import (
	"errors"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Wave 52: cross-name/prefix shared credentials, format-
// character labels, encoded proof-in-request shapes, and
// judge control boundaries.

func TestWave52SharedCredentialSpellingsRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	admin := authValue("admin")
	raw := strings.TrimPrefix(admin, "Bearer ")
	cases := []map[string]string{
		{"X-Api-Key": admin},
		{"Authorization": raw},
		{"Authorization": "bearer " + raw},
		{"Authorization": "Bearer  " + raw + " "},
	}
	for _, headers := range cases {
		in := hardeningInput(srv)
		in.Low.AuthHeaders = headers
		if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("shared credential %v accepted: %v", headers, err)
		}
	}
	// Cookie carrying the admin token value.
	in := hardeningInput(srv)
	in.Low.AuthHeaders = map[string]string{}
	in.Low.Cookies = map[string]string{"session": raw}
	if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("admin token in low cookie accepted: %v", err)
	}
	// Genuinely different credentials still pass.
	in = hardeningInput(srv)
	if err := in.validate(); err != nil {
		t.Fatalf("distinct credentials refused: %v", err)
	}
}

func TestWave52FormatCharacterLabelsRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	for _, label := range []string{"low\u200b", "low\u202e", "\u00a0low", "low\ufeff"} {
		in := hardeningInput(srv)
		in.Low.Label = label
		if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("label %q accepted: %v", label, err)
		}
	}
}

func TestWave52EncodedProofInRequestRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	proof := "admin-only-private-value"
	doubleEncoded := strings.ReplaceAll(proof, "-", "%252D")
	unicodeEscaped := `\u0061dmin-only-private-value`
	for _, url := range []string{
		srv.URL + "/vuln/admin/users?x=" + doubleEncoded,
		srv.URL + "/vuln/admin/users#" + proof,
	} {
		in := hardeningInput(srv)
		in.Request.URL = url
		if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("proof in URL %s accepted: %v", url, err)
		}
	}
	in := hardeningInput(srv)
	in.Request.Method = "POST"
	in.Request.RequestBody = `{"note":"` + unicodeEscaped + `"}`
	if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unicode-escaped proof in body accepted: %v", err)
	}
}

func TestWave52JudgeControlBoundaries(t *testing.T) {
	base := RunObservation{
		AdminLabel: "admin", LowLabel: "low", Method: "GET",
		ProofKind: ProofPrivate, ProofHash: "abc", BaselineOK: true,
		Low: legObs{Status: 200, ProofPresent: true},
	}
	// Unauth redirect without proof: clean control.
	obs := base
	obs.Unauth = legObs{Status: 302}
	if d := JudgeRun(obs); d.Verdict != oracle.Confirmed {
		t.Fatalf("unauth 302 no proof: %+v", d)
	}
	// Unauth proof present even on refusal status: public.
	obs.Unauth = legObs{Status: 403, ProofPresent: true}
	if d := JudgeRun(obs); d.Verdict == oracle.Confirmed || d.Rule != RulePublicAccess {
		t.Fatalf("unauth proof on 403: %+v", d)
	}
	// Low proof present on refusal status is still served
	// proof (error body carrying privileged data).
	obs = base
	obs.Low = legObs{Status: 403, ProofPresent: true}
	obs.Unauth = legObs{Status: 403}
	if d := JudgeRun(obs); d.Verdict != oracle.Confirmed {
		t.Fatalf("low proof on 403: %+v", d)
	}
	// Nonsense statuses never confirm without proof.
	obs = base
	obs.Low = legObs{Status: 600}
	obs.Unauth = legObs{Status: 403}
	if d := JudgeRun(obs); d.Verdict == oracle.Confirmed {
		t.Fatalf("status 600 confirmed: %+v", d)
	}
	// State mode: unauth skipped control cannot confirm.
	obs = base
	obs.ProofKind = ProofState
	obs.Low = legObs{Status: 200, EffectPresent: true}
	obs.Unauth = legObs{Skipped: true, PreStateWrong: true}
	if d := JudgeRun(obs); d.Verdict == oracle.Confirmed || d.Rule != RuleControlFailed {
		t.Fatalf("state unauth skipped: %+v", d)
	}
}

func TestWave52TraceNeverLeaksProofOrAuth(t *testing.T) {
	_, srv, _, _ := setup(t)
	in := hardeningInput(srv)
	p := &probe{in: in, cleanupOK: true}
	p.res.RedactValues = []string{in.ExpectContains}
	trace := p.traceOf(replay.Result{
		Exchange: models.Exchange{Status: 200, ResponseBody: in.ExpectContains},
		Trace: replay.Trace{Method: "GET", URL: srv.URL + "/x?note=" + in.ExpectContains,
			RequestHeaders: map[string]string{"Authorization": authValue("admin"), "X-Note": in.ExpectContains}},
	})
	if strings.Contains(trace, in.ExpectContains) {
		t.Fatalf("proof leaked in trace: %q", trace)
	}
	if strings.Contains(trace, authValue("admin")) {
		t.Fatalf("auth leaked in trace: %q", trace)
	}
}
