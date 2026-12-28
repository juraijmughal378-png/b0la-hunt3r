package bfla

// Adversarial review 2026-12-28 (wave A, lane 2): bfla
// honesty holes not covered by the 2026-12-26 lane.
//
//   - JudgeRun confirmed on an inconsistent low-leg
//     record: a status outside the HTTP range, a no-body
//     status (1xx/204/205/304) carrying proof, or a
//     skipped leg carrying proof/effect. oracle.Judge
//     gained exactly these guards on 2026-12-26; the
//     function-level judge did not (wave52 pinned only
//     "status 600 without proof").
//   - Recorded credential carriers manufactured proof:
//     bracket/nested/fullwidth/zero-width query names
//     (proofcontract bound these in pack URLs on
//     2026-12-26, bfla's recorded-URL check did not),
//     glued key headers (AccessKey/SigningKey) recorded
//     or shared by both identities, and recorded bodies
//     carrying refresh_token/client_secret, form token=,
//     a duplicate key whose second value is the secret,
//     or a unicode-escaped key.
//   - Identity labels that read as one identity
//     (Cyrillic/fullwidth lookalike, case-only) or as
//     the reserved unauthenticated label in disguise
//     passed validation and confirmed in JudgeRun;
//     proofcontract folds these spellings (2026-12-26).
//   - Traces leaked credential/proof material in
//     spellings the exact-substring masker misses: a
//     short identity credential under an innocuous
//     header, the session value inside a cookie string,
//     and base64/hex echoes of the private proof value.

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func TestReview20261228JudgeRunInconsistentRecordNeverConfirms(t *testing.T) {
	base := RunObservation{
		AdminLabel: "admin", LowLabel: "bob", Method: "GET",
		ProofKind: ProofCanary, ProofHash: hashOf("proof"), BaselineOK: true,
		Unauth: legObs{Status: 403},
	}
	for name, low := range map[string]legObs{
		"status 600 with proof":  {Status: 600, ProofPresent: true},
		"status 99 with proof":   {Status: 99, ProofPresent: true},
		"status -1 with proof":   {Status: -1, ProofPresent: true},
		"204 with proof":         {Status: 204, ProofPresent: true},
		"205 with proof":         {Status: 205, ProofPresent: true},
		"304 with proof":         {Status: 304, ProofPresent: true},
		"103 with proof":         {Status: 103, ProofPresent: true},
		"skipped leg with proof": {Status: 200, ProofPresent: true, Skipped: true},
	} {
		obs := base
		obs.Low = low
		if d := JudgeRun(obs); d.Verdict == oracle.Confirmed {
			t.Errorf("%s: confirmed on an inconsistent record: %+v", name, d)
		}
	}
	// State mode: skipped / out-of-range legs with an
	// effect flag are the same inconsistent record.
	for name, low := range map[string]legObs{
		"state skipped with effect":    {Status: 200, EffectPresent: true, Skipped: true},
		"state status 600 with effect": {Status: 600, EffectPresent: true},
	} {
		obs := base
		obs.ProofKind = ProofState
		obs.Method = "POST"
		obs.Low = low
		if d := JudgeRun(obs); d.Verdict == oracle.Confirmed {
			t.Errorf("%s: confirmed on an inconsistent record: %+v", name, d)
		}
	}
	// Positive controls: proof in a real error body still
	// confirms (oracle parity), as does the genuine 200
	// and a genuine state effect (204 delete included:
	// the effect is read back, not read from the body).
	for name, mutate := range map[string]func(*RunObservation){
		"403 with proof": func(o *RunObservation) { o.Low = legObs{Status: 403, ProofPresent: true} },
		"200 with proof": func(o *RunObservation) { o.Low = legObs{Status: 200, ProofPresent: true} },
		"state 204 effect": func(o *RunObservation) {
			o.ProofKind, o.Method = ProofState, "DELETE"
			o.Low = legObs{Status: 204, EffectPresent: true}
		},
	} {
		obs := base
		mutate(&obs)
		if d := JudgeRun(obs); d.Verdict != oracle.Confirmed {
			t.Errorf("%s: got %+v, want CONFIRMED candidate", name, d)
		}
	}
}

func TestReview20261228RecordedCredentialCarriersRefused(t *testing.T) {
	_, srv, marker, _ := setup(t)
	for name, suffix := range map[string]string{
		"bracket token":   "?token[]=SUPERSECRETVALUE",
		"nested password": "?user[password]=SUPERSECRETVALUE",
		"fullwidth token": "?ｔoken=SUPERSECRETVALUE",
		"zw token":        "?tok\u200ben=SUPERSECRETVALUE",
		"matrix bracket":  ";token[]=SUPERSECRETVALUE",
	} {
		in := readInput(srv, "/vuln/admin/users"+suffix, marker)
		if err := in.validate(); err == nil {
			t.Errorf("recorded URL %s accepted; the admin credential would ride every leg", name)
		}
	}
	for name, body := range map[string]string{
		"refresh_token":    `{"refresh_token":"SUPERSECRETVALUE"}`,
		"client_secret":    `{"client_secret":"SUPERSECRETVALUE"}`,
		"accessKey":        `{"accessKey":"SUPERSECRETVALUE"}`,
		"form token":       `token=SUPERSECRETVALUE`,
		"duplicate key":    `{"token":"","token":"SUPERSECRETVALUE"}`,
		"escaped key":      `{"\u0074oken":"SUPERSECRETVALUE"}`,
		"nested in object": `{"auth":{"refresh_token":"SUPERSECRETVALUE"}}`,
	} {
		in := readInput(srv, "/vuln/admin/users", marker)
		in.Request.Method = "POST"
		in.Request.RequestBody = body
		in.Engine = engine(true)
		if err := in.validate(); err == nil {
			t.Errorf("recorded body %s accepted; identities supply auth, the body must not", name)
		}
	}
	// Glued key headers: recorded, and shared by both
	// identities under the same innocuous-looking name.
	for _, header := range []string{"AccessKey", "SigningKey", "MasterKey"} {
		in := readInput(srv, "/vuln/admin/users", marker)
		in.Request.RequestHeaders = []models.HeaderRecord{
			{Name: header, Present: true, Value: "SUPERSECRETVALUE"}}
		if err := in.validate(); err == nil {
			t.Errorf("recorded %s header accepted", header)
		}
		in = readInput(srv, "/vuln/admin/users", marker)
		shared := "shared-" + "fixture-value"
		in.Admin.AuthHeaders = map[string]string{header: shared}
		in.Low.AuthHeaders = map[string]string{header: shared}
		if err := in.validate(); err == nil {
			t.Errorf("shared credential under %s on both identities accepted", header)
		}
	}
	// Positive controls: ordinary names and payloads stay
	// allowed, including a role payload (the function
	// being invoked) and a {{marker}} plant.
	for name, mutate := range map[string]func(*Input){
		"ordinary query": func(in *Input) { in.Request.URL += "?view=full&author=alice" },
		"role payload": func(in *Input) {
			in.Request.Method, in.Engine = "POST", engine(true)
			in.Request.RequestBody = `{"role":"admin","name":"widget","author":"alice"}`
		},
		"marker plant": func(in *Input) {
			in.Request.Method, in.Engine = "POST", engine(true)
			in.Request.RequestBody = `{"token":"{{marker}}"}`
		},
		"token_type metadata": func(in *Input) {
			in.Request.Method, in.Engine = "POST", engine(true)
			in.Request.RequestBody = `{"token_type":"bearer","grant_type":"client_credentials"}`
		},
		"ordinary header": func(in *Input) {
			in.Request.RequestHeaders = []models.HeaderRecord{
				{Name: "X-Author", Present: true, Value: "alice"}}
		},
	} {
		in := readInput(srv, "/vuln/admin/users", marker)
		mutate(&in)
		if err := in.validate(); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
}

func TestReview20261228IdentityLabelDisguisesRefused(t *testing.T) {
	_, srv, marker, _ := setup(t)
	for name, mutate := range map[string]func(*Input){
		"cyrillic low reads as admin": func(in *Input) {
			in.Admin.Label, in.Low.Label = "alice", "\u0430lice"
		},
		"case-only distinct": func(in *Input) {
			in.Admin.Label, in.Low.Label = "Alice", "alice"
		},
		"fullwidth reserved": func(in *Input) { in.Low.Label = "ｕnauthenticated" },
		"cyrillic reserved":  func(in *Input) { in.Low.Label = "un\u0430uthenticated" },
	} {
		in := readInput(srv, "/vuln/admin/users", marker)
		mutate(&in)
		if err := in.validate(); err == nil {
			t.Errorf("%s accepted; labels that read as one identity are one identity", name)
		}
	}
	// JudgeRun alone must not confirm a lookalike pair.
	obs := RunObservation{
		AdminLabel: "alice", LowLabel: "\u0430lice", Method: "GET",
		ProofKind: ProofCanary, ProofHash: hashOf("proof"), BaselineOK: true,
		Low: legObs{Status: 200, ProofPresent: true}, Unauth: legObs{Status: 403},
	}
	if d := JudgeRun(obs); d.Verdict == oracle.Confirmed {
		t.Errorf("lookalike identity pair confirmed: %+v", d)
	}
	// Positive control: genuinely distinct labels confirm.
	obs.LowLabel = "bob"
	if d := JudgeRun(obs); d.Verdict != oracle.Confirmed {
		t.Errorf("distinct labels: got %+v, want CONFIRMED candidate", d)
	}
}

func TestReview20261228TraceNeverLeaksEncodedOrShortSecrets(t *testing.T) {
	proof := "admin-only-" + "private-value"
	cookieValue := "admincookievalue123"
	shortSecret := "hunter2"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/b0la-negative-control" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"proof":%q,"b64":%q,"hex":%q,"cookie":%q}`,
			proof, base64.StdEncoding.EncodeToString([]byte(proof)),
			hex.EncodeToString([]byte(proof)), cookieValue)
	}))
	defer srv.Close()
	admin := models.Identity{
		Label: "admin",
		AuthHeaders: map[string]string{
			"Authorization": "Bearer admin-token-value",
			"X-Custom":      "session=" + cookieValue,
		},
	}
	low := models.Identity{
		Label: "bob",
		AuthHeaders: map[string]string{
			"Authorization": "Bearer bob-token-value",
			"X-Custom":      shortSecret,
		},
	}
	res, err := Run(context.Background(), Input{
		Engine: engine(false), Admin: admin, Low: low,
		Request:        models.Exchange{Method: "GET", URL: srv.URL + "/admin/users"},
		ExpectContains: proof,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed {
		t.Fatalf("decision = %+v, want CONFIRMED (positive control)", res.Decision)
	}
	leaks := []string{
		proof, shortSecret, cookieValue,
		base64.StdEncoding.EncodeToString([]byte(proof)),
		hex.EncodeToString([]byte(proof)),
	}
	for _, leg := range res.Legs {
		for _, leak := range leaks {
			if strings.Contains(leg.Trace, leak) {
				t.Errorf("secret %q leaked in %s trace:\n%s", leak, leg.Name, leg.Trace)
			}
		}
	}
}
