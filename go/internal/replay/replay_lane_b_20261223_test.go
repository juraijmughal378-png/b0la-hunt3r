package replay

// Lane B (2026-12-23): credential echo, redirect and
// header-injection hardening. A server that echoes B's
// credential back bare (benign body field, custom
// header, redirect target, ETag) or names a header with
// the canary marker must not put either into the trace
// or the captured exchange; recorded header values ride
// only on an allowlist; identity material cannot steer
// the replay with routing/conditional headers.

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

const (
	laneBSecret = "bob-live-credential-9f27"
	laneBCookie = "bob-cookie-value-42"
	laneBMarker = "b0la-canary-0123456789abcdef0123456789abcdef"
)

func laneBBob() models.Identity {
	return models.Identity{
		Label:       "bob",
		AuthHeaders: map[string]string{"Authorization": "Bearer " + laneBSecret},
		Cookies:     map[string]string{"sess": laneBCookie},
	}
}

// The redirect is captured, never followed, and every
// echo of B's credential/canary in it is scrubbed from
// the trace and the allowlisted exchange headers.
func TestLaneBCredentialEchoAndRedirect(t *testing.T) {
	landed := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/landing" {
			landed++
		}
		w.Header().Set("ETag", `"`+laneBSecret+`"`)
		w.Header().Set("X-Echo", laneBSecret+" "+laneBCookie)
		w.Header().Set(laneBMarker, "1")
		w.Header().Set("Location", "/landing?state="+laneBSecret)
		w.WriteHeader(http.StatusFound)
		fmt.Fprintf(w, `{"echo":%q,"b64":%q,"note":"ok"}`,
			laneBSecret, base64.StdEncoding.EncodeToString([]byte(laneBSecret)))
	}))
	defer srv.Close()

	e := NewEngine(Options{MinInterval: -1})
	res, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1",
	}, laneBBob())
	if err != nil {
		t.Fatal(err)
	}
	if landed != 0 || res.Exchange.Status != http.StatusFound {
		t.Fatalf("redirect followed or not captured: landed=%d status=%d", landed, res.Exchange.Status)
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	for _, leak := range []string{laneBSecret, laneBCookie, laneBMarker,
		base64.StdEncoding.EncodeToString([]byte(laneBSecret))} {
		if strings.Contains(trace, leak) {
			t.Errorf("trace leaks %q: %s", leak, trace)
		}
	}
	for _, h := range res.Exchange.ResponseHeaders {
		if strings.Contains(h.Value, laneBSecret) || strings.Contains(h.Value, laneBMarker) {
			t.Errorf("exchange header %s leaks echo: %q", h.Name, h.Value)
		}
	}
	// The exchange body stays raw for the oracle.
	if !strings.Contains(res.Exchange.ResponseBody, laneBSecret) {
		t.Errorf("exchange body should stay raw for the oracle: %q", res.Exchange.ResponseBody)
	}
}

// Recorded values ride only on the carry allowlist: a
// custom header that may hold A's credential, a canary
// planted in an allowlisted value, and a duplicated
// allowlisted name all stay behind.
func TestLaneBRecordedHeaderAllowlist(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()

	e := NewEngine(Options{MinInterval: -1})
	_, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X-Note", Present: true, Value: "alice-custom-credential-77"},
			{Name: "X-Cred", Present: true, Value: "alice-cred-88"},
			{Name: "Accept", Present: true, Value: laneBMarker},
			{Name: "Accept-Language", Present: true, Value: "en"},
			{Name: "X-Api-Version", Present: true, Value: "2026-12"},
			{Name: "Content-Type", Present: true, Value: "application/json"},
			{Name: "content-type", Present: true, Value: "text/plain"},
		},
	}, laneBBob())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"X-Note", "X-Cred", "Accept", "Content-Type"} {
		if v := got.Get(name); v != "" {
			t.Errorf("%s carried into replay: %q", name, v)
		}
	}
	if got.Get("Accept-Language") != "en" || got.Get("X-Api-Version") != "2026-12" {
		t.Errorf("allowlisted negotiation headers lost: %v", got)
	}
	if !CarryableHeader("Accept") || CarryableHeader("X-Note") || CarryableHeader("Authorization") {
		t.Errorf("CarryableHeader disagrees with the carry allowlist")
	}
}

// Identity material cannot steer or suppress the replay
// with routing/conditional headers, and cannot plant
// the canary marker.
func TestLaneBIdentityHeaderInjectionRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	for name, id := range map[string]models.Identity{
		"routing":    {Label: "bob", AuthHeaders: map[string]string{"X-Original-URL": "/admin"}},
		"range":      {Label: "bob", AuthHeaders: map[string]string{"Range": "bytes=0-1"}},
		"idempotent": {Label: "bob", AuthHeaders: map[string]string{"Idempotency-Key": "k-1"}},
		"canary":     {Label: "bob", AuthHeaders: map[string]string{"X-Api-Key": laneBMarker}},
		"cookie-canary": {Label: "bob",
			Cookies: map[string]string{"sess": laneBMarker}},
	} {
		if _, err := e.Replay(context.Background(), rec, id); err == nil {
			t.Errorf("%s identity material was sent, want refusal", name)
		} else if strings.Contains(err.Error(), laneBMarker) {
			t.Errorf("%s refusal echoes the marker: %v", name, err)
		}
	}
}

type laneBErrTransport struct{ secret string }

func (tr laneBErrTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, errors.New("dial failed echoing " + tr.secret)
}

// A transport error echoing B's credential is scrubbed
// by literal value, not only by URL/shape.
func TestLaneBTransportErrCredentialEcho(t *testing.T) {
	e := NewEngine(Options{
		MinInterval: -1,
		Client:      &http.Client{Transport: laneBErrTransport{secret: laneBSecret}},
	})
	res, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: "http://127.0.0.1:9/x",
	}, laneBBob())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.TransportErr, laneBSecret) {
		t.Fatalf("transport error leaks credential: %q", res.TransportErr)
	}
}

// Base64/hex echoes of the marker mask to its hash;
// unrelated encoded data stays readable.
func TestLaneBEncodedCanaryMasking(t *testing.T) {
	want := "canary-sha256:" + canary.Hash(laneBMarker)
	for name, in := range map[string]string{
		"base64":     base64.StdEncoding.EncodeToString([]byte(laneBMarker)),
		"base64-mid": base64.StdEncoding.EncodeToString([]byte("xx" + laneBMarker + "yy")),
		"base64-url": base64.RawURLEncoding.EncodeToString([]byte(laneBMarker)),
		"hex":        hex.EncodeToString([]byte(laneBMarker)),
	} {
		if got := canary.MaskMarkers("field=" + in + " end"); !strings.Contains(got, want) ||
			strings.Contains(got, in) {
			t.Errorf("%s echo not masked: %q", name, got)
		}
	}
	benign := base64.StdEncoding.EncodeToString([]byte("ordinary encoded note text"))
	if got := canary.MaskMarkers(benign); got != benign {
		t.Errorf("benign base64 mangled: %q", got)
	}
}

// The recorder drops a header whose name is the marker
// and scrubs colon-shaped credentials in policy values.
func TestLaneBRecorderHeaderNameAndColonScrub(t *testing.T) {
	recs := recorder.SanitizeHeaders([]models.HeaderRecord{
		{Name: laneBMarker, Present: true, Value: "1"},
		{Name: "origin", Present: true, Value: "password: hunter2value"},
		{Name: "accept", Present: true, Value: "application/json"},
	})
	for _, r := range recs {
		if strings.Contains(r.Name, laneBMarker) || strings.Contains(r.Value, "hunter2value") {
			t.Errorf("recording leaks: %+v", r)
		}
	}
}

// Allowlist spellings: a cloned snapshot normalises
// hand-built entries while dropping wildcard/percent
// patterns. The trailing root dot stays refused, as
// pinned by the parser-differential waves.
func TestLaneBScopeAllowlistSpellings(t *testing.T) {
	if _, err := scope.NewScope("localhost").Check("http://localhost./x"); err == nil {
		t.Errorf("trailing-dot localhost approved, want pinned refusal")
	}
	hand := (&scope.Scope{AllowedHosts: map[string]bool{
		" LOCALHOST ": true, "*.example": true, "evil.example": false,
	}}).Clone()
	if _, err := hand.Check("http://localhost/x"); err != nil {
		t.Errorf("cloned hand-built entry not normalised: %v", err)
	}
	if _, err := hand.Check("http://sub.example/x"); err == nil {
		t.Errorf("wildcard entry approved a host")
	}
	if _, err := hand.Check("http://evil.example/x"); err == nil {
		t.Errorf("false entry approved a host")
	}
}
