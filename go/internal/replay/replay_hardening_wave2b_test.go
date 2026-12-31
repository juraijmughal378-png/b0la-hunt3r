package replay

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 2B: secret redaction + allowlist bypass review.
// Compound credential names (refresh_token, csrf_token) slipped
// past the header-value pair scrubber, which only matched a
// credential word at a word boundary; Bearer/Basic material in
// an ordinary header or body was not masked at all; code /
// passcode headers were neither stripped from a recording nor
// redacted in the trace; and JSON/XML secret fields with
// non-string or dotted-key shapes leaked into the trace body.
func TestWave2BTraceCompoundBearerAndCodeSecrets(t *testing.T) {
	var gotVerify, gotPasscode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotVerify = r.Header.Get("X-Verification-Code")
		gotPasscode = r.Header.Get("X-Passcode")
		w.Header().Set("Link", "</x?refresh_token=REFRESHSECRET&id_token=IDSECRET&csrf_token=CSRFSECRET>; rel=next")
		w.Header().Set("X-Custom", "Bearer BEARERSECRETVALUE")
		w.Header().Set("X-Verification-Code", "RESPVERIFYSECRET")
		w.Header().Set("X-Passcode", "RESPPASSCODESECRET")
		fmt.Fprint(w, `{"password":12345678,"user.token":"DOTSECRET",`+
			`"api_key":["ARRAYSECRET"],"passcode":"JSONPASSCODE"}`+
			`<password>XMLSECRET</password> Authorization: Bearer BODYBEARERSECRET `+
			`passcode=FORMPASSCODE`)
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		// code= is refused as a credential carrier since
		// wave3 lane B; QUERYPASSCODE rides the response
		// Link header below for trace redaction.
		URL: srv.URL + "/x?digest=QUERYAUTHCODE&next=/y",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X-Verification-Code", Present: true, Value: "OWNERVERIFY"},
			{Name: "X-Passcode", Present: true, Value: "OWNERPASSCODE"},
			{Name: "Content-Type", Present: true, Value: "application/json"},
		},
	}
	res, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if gotVerify != "" || gotPasscode != "" {
		t.Fatalf("owner code material carried: verify=%q passcode=%q", gotVerify, gotPasscode)
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	for _, secret := range []string{
		"REFRESHSECRET", "IDSECRET", "CSRFSECRET", "BEARERSECRETVALUE",
		"RESPVERIFYSECRET", "RESPPASSCODESECRET", "12345678", "DOTSECRET",
		"ARRAYSECRET", "JSONPASSCODE", "XMLSECRET", "BODYBEARERSECRET",
		"FORMPASSCODE", "QUERYPASSCODE", "QUERYAUTHCODE",
		"OWNERVERIFY", "OWNERPASSCODE",
	} {
		if strings.Contains(trace, secret) {
			t.Errorf("trace leaks %q: %s", secret, trace)
		}
	}
	if !strings.Contains(res.Trace.URL, "next=%2Fy") && !strings.Contains(res.Trace.URL, "next=/y") {
		t.Errorf("benign query parameter lost from trace URL: %q", res.Trace.URL)
	}
}

// A canary marker echoed back upper-cased (a field the app
// normalises) or percent-encoded (a URL the app built) is
// still the raw marker to any reader who folds case or
// decodes: masking must catch both spellings, in bodies and
// in the trace URL (where URL parsing itself decodes %2d to
// '-' and would otherwise reconstitute the marker).
func TestWave2BCanaryCaseAndPercentMasked(t *testing.T) {
	marker := "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef"
	upper := strings.ToUpper(marker)
	encoded := "b0la%2dcanary%2d0123456789abcdef0123456789abcdef"
	for _, s := range []string{marker, upper, encoded, "x " + upper + " y"} {
		got := MaskCanaries(s)
		if strings.Contains(strings.ToLower(got), marker) ||
			strings.Contains(got, "0123456789abcdef") {
			t.Errorf("MaskCanaries(%q) = %q, marker recoverable", s, got)
		}
		if !strings.Contains(got, "canary-sha256:") {
			t.Errorf("MaskCanaries(%q) = %q, want hash form", s, got)
		}
	}
	// Same hash for every spelling: the binding is to the
	// marker, not its spelling.
	if MaskCanaries(upper) != MaskCanaries(marker) ||
		MaskCanaries(encoded) != MaskCanaries(marker) {
		t.Errorf("spelling-dependent hash: %q / %q / %q",
			MaskCanaries(marker), MaskCanaries(upper), MaskCanaries(encoded))
	}
	traceURL := scrubTraceURL("http://127.0.0.1/x/" + encoded + "?next=" + encoded)
	if strings.Contains(traceURL, marker) || strings.Contains(traceURL, "0123456789abcdef") {
		t.Errorf("trace URL reconstituted marker: %q", traceURL)
	}
}

// Transport errors carry the URL as the transport normalised
// it (scheme/host lower-cased), so exact-match replacement of
// the recorded spelling missed and the credential query
// leaked. A URL that fails to parse must not keep its
// userinfo in the trace either.
func TestWave2BScrubErrNormalisedAndUnparseable(t *testing.T) {
	msg := scrubErr(
		errors.New(`Get "http://127.0.0.1/x?token=TOKSECRET": dial refused`),
		"HTTP://127.0.0.1/x?token=TOKSECRET")
	if strings.Contains(msg, "TOKSECRET") {
		t.Fatalf("normalised URL secret leaked in error: %q", msg)
	}
	got := scrubTraceURL("http://user:" + "PASS" + "SECRET@127.0.0.1:badport/x?token=" + "TOK" + "SECRET")
	if strings.Contains(got, "PASSSECRET") || strings.Contains(got, "TOKSECRET") {
		t.Fatalf("unparseable URL kept credentials: %q", got)
	}
}

// The write opt-in covers the four known write verbs only.
// An identity-supplied method-override header naming an
// unknown verb (TRACE, PURGE, ...) must stay refused even
// with AllowStateChanging, exactly like an unknown outer
// verb or a tunnelled _method; a known write verb stays
// allowed under the opt-in.
func TestWave2BMethodOverrideIdentityUnknownVerbRefused(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1, AllowStateChanging: true})
	rec := models.Exchange{IdentityLabel: "alice", Method: "POST", URL: srv.URL + "/x"}
	for _, verb := range []string{"TRACE", "CONNECT", "PURGE", "FROBNICATE"} {
		id := models.Identity{Label: "bob", AuthHeaders: map[string]string{
			"X-HTTP-Method-Override": verb,
		}}
		if _, err := e.Replay(context.Background(), rec, id); !errors.Is(err, ErrMethodNotAllowed) {
			t.Errorf("override %s under write opt-in: err = %v, want ErrMethodNotAllowed", verb, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("refused overrides sent traffic: %d hits", hits.Load())
	}
	id := models.Identity{Label: "bob", AuthHeaders: map[string]string{
		"X-HTTP-Method-Override": "DELETE",
	}}
	if _, err := e.Replay(context.Background(), rec, id); err != nil {
		t.Fatalf("known write override under opt-in refused: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("allowed override did not send: %d hits", hits.Load())
	}
}
