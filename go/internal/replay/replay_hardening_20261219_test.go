package replay

// Adversarial hardening (2026-12-19): cross-origin
// redirect auth handling, same-identity spellings,
// recorded auth/identity header spellings, trace
// redaction of URL-bearing response headers and
// credential parameters, and write gating against
// method tunnelling / unknown verbs. Every behaviour
// change was confirmed failing first.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A redirect to another origin must never be followed
// (B's auth must not reach the other origin), and the
// captured Location/Refresh/WWW-Authenticate values must
// not leak credential material into the trace.
func TestHardening20261219CrossOriginRedirectAuthNotLeaked(t *testing.T) {
	var otherHits atomic.Int32
	var otherAuth atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		otherAuth.Store(r.Header.Get("Authorization") + r.Header.Get("Cookie"))
	}))
	defer other.Close()
	otherHost := strings.TrimPrefix(other.URL, "http://")

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location",
			"http://user:LOC-PASS@"+otherHost+"/landing?access_token=LOC-SECRET&view=full")
		w.Header().Set("Refresh", "0; url="+other.URL+"/next?session=REFRESH-SECRET")
		w.Header().Set("WWW-Authenticate", `Digest nonce="NONCE-SECRET"`)
		w.WriteHeader(http.StatusFound)
	}))
	defer origin.Close()

	res, err := fastEngine().Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: origin.URL + "/notes/1"}, bob)
	if err != nil {
		t.Fatal(err)
	}
	if res.Exchange.Status != http.StatusFound {
		t.Fatalf("status = %d, want captured 302", res.Exchange.Status)
	}
	if otherHits.Load() != 0 {
		t.Fatalf("cross-origin redirect followed: %d hits, auth %q", otherHits.Load(), otherAuth.Load())
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	for _, secret := range []string{"LOC-PASS", "LOC-SECRET", "REFRESH-SECRET", "NONCE-SECRET"} {
		if strings.Contains(trace, secret) {
			t.Errorf("trace leaks %q: %s", secret, trace)
		}
	}
	if loc := res.Trace.ResponseHeaders["Location"]; !strings.Contains(loc, "view=full") {
		t.Errorf("trace Location %q lost ordinary query", loc)
	}
}

// Case and fullwidth spellings of the owner's label are
// the same identity: replaying alice's recording as
// "ALICE" or "ａlice" proves nothing and must be refused
// before traffic, like the exact spelling.
func TestHardening20261219SameIdentitySpellingsRefused(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	e := fastEngine()
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	for _, label := range []string{"ALICE", "Alice", "ａlice", "ＡＬＩＣＥ"} {
		if _, err := e.Replay(context.Background(), rec, models.Identity{Label: label}); err == nil {
			t.Errorf("replay as %q of alice's recording accepted", label)
		}
	}
	upper := models.Exchange{IdentityLabel: "ALICE", Method: "GET", URL: srv.URL + "/x"}
	if _, err := e.Replay(context.Background(), upper, models.Identity{Label: "alice"}); err == nil {
		t.Error("replay as alice of ALICE's recording accepted")
	}
	if hits.Load() != 0 {
		t.Fatalf("refused replays sent traffic: %d hits", hits.Load())
	}
	if _, err := e.Replay(context.Background(), rec, models.Identity{Label: "alice2"}); err != nil {
		t.Fatalf("distinct identity refused: %v", err)
	}
}

// Recorded headers that carry credentials, assert the
// owner's identity to a trusting proxy, override the
// method (underscore spelling), or steer content
// negotiation must not ride into B's replay, whatever
// spelling the recording uses.
func TestHardening20261219RecordedHeaderSpellingsNotCarried(t *testing.T) {
	captured := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range []string{
			"X-Key", "Key", "X-CSRF", "CSRFToken", "APIToken",
			"X-Forwarded-User", "X-Remote-User", "X-User-Id",
			"X_HTTP_METHOD_OVERRIDE", "X_Forwarded_For",
			"Accept-Encoding", "Accept",
		} {
			captured[name] = r.Header.Get(name)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	rec := models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/api/notes/1",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X-Key", Present: true, Value: "OWNER-KEY"},
			{Name: "Key", Present: true, Value: "OWNER-KEY2"},
			{Name: "X-CSRF", Present: true, Value: "OWNER-CSRF"},
			{Name: "CSRFToken", Present: true, Value: "OWNER-CSRF2"},
			{Name: "APIToken", Present: true, Value: "OWNER-APITOKEN"},
			{Name: "X-Forwarded-User", Present: true, Value: "alice"},
			{Name: "X-Remote-User", Present: true, Value: "alice"},
			{Name: "X-User-Id", Present: true, Value: "alice-id"},
			{Name: "X_HTTP_METHOD_OVERRIDE", Present: true, Value: "DELETE"},
			{Name: "X_Forwarded_For", Present: true, Value: "10.0.0.1"},
			{Name: "Accept-Encoding", Present: true, Value: "br"},
			{Name: "Accept", Present: true, Value: "application/json"},
		},
	}
	res, err := fastEngine().Replay(context.Background(), rec, bob)
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range captured {
		if name == "Accept" {
			continue
		}
		// Accept-Encoding: Go's transport may add its own
		// gzip offer; the recorded "br" must not survive.
		if name == "Accept-Encoding" && v == "gzip" {
			continue
		}
		if v != "" {
			t.Errorf("recorded header %s carried into replay: %q", name, v)
		}
	}
	if captured["Accept"] != "application/json" {
		t.Errorf("ordinary header lost: %q", captured["Accept"])
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	for _, secret := range []string{"OWNER-KEY", "OWNER-CSRF", "OWNER-APITOKEN", "alice-id"} {
		if strings.Contains(trace, secret) {
			t.Errorf("trace leaks %q: %s", secret, trace)
		}
	}
}

// B's own credential headers under non-standard names
// must be redacted in the trace, and credential-shaped
// query parameters (pwd, sid, PHPSESSID, connect.sid,
// OAuth code) must not survive into the trace URL.
func TestHardening20261219TraceRedactionSpellings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// pass= in the recorded URL is refused as a
		// credential carrier since lane E 2026-12-30, so
		// the pass secret rides the response side, where
		// trace redaction must still mask it.
		w.Header().Set("X-Note", "pass=PWD-SECRET code=SID-SECRET code=CODE-SECRET connect.code=CONNECT-SECRET")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	// code= in the recorded URL is refused as a
	// credential carrier since wave3 lane B, so the code
	// secrets ride the response side above, where trace
	// redaction must still mask them.
	u := srv.URL + "/x?sessid=PHP-SECRET&csrf=CSRF-SECRET&view=full"
	as := models.Identity{Label: "bob", AuthHeaders: map[string]string{
		"X-Key":  "BOB-KEY-SECRET",
		"X-CSRF": "BOB-CSRF-SECRET",
	}}
	res, err := fastEngine().Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: u}, as)
	if err != nil {
		t.Fatal(err)
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	for _, secret := range []string{
		"PWD-SECRET", "SID-SECRET", "PHP-SECRET", "CONNECT-SECRET",
		"CODE-SECRET", "CSRF-SECRET", "BOB-KEY-SECRET", "BOB-CSRF-SECRET",
	} {
		if strings.Contains(trace, secret) {
			t.Errorf("trace leaks %q: %s", secret, trace)
		}
	}
	if !strings.Contains(res.Trace.URL, "view=full") {
		t.Errorf("trace URL %q lost ordinary query", res.Trace.URL)
	}
}

// Write gating must also cover method tunnelling: a
// "safe" GET carrying _method=DELETE (query or form
// body) is a write on servers honouring the override,
// and unknown verbs stay refused even when the operator
// opted into state-changing replay.
func TestHardening20261219WriteGatingTunnelAndUnknownVerbs(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	e := fastEngine()
	tunnels := []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x?_method=DELETE"},
		{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x?%5fmethod=delete"},
		{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x", RequestBody: "_method=DELETE&id=1"},
		{IdentityLabel: "alice", Method: "HEAD", URL: srv.URL + "/x?_method=PUT"},
	}
	for _, rec := range tunnels {
		if _, err := e.Replay(context.Background(), rec, bob); err == nil {
			t.Errorf("method tunnel accepted without write opt-in: %s %s body %q",
				rec.Method, rec.URL, rec.RequestBody)
		}
	}
	// A tunnel naming a safe verb, and a mutating tunnel
	// under explicit write opt-in, remain allowed.
	if _, err := e.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x?_method=GET"}, bob); err != nil {
		t.Errorf("safe-verb tunnel refused: %v", err)
	}
	writes := NewEngine(Options{MinInterval: -1, AllowStateChanging: true})
	if _, err := writes.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x?_method=DELETE"}, bob); err != nil {
		t.Errorf("mutating tunnel refused despite write opt-in: %v", err)
	}
	if _, err := writes.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "POST", URL: srv.URL + "/x"}, bob); err != nil {
		t.Errorf("POST refused despite write opt-in: %v", err)
	}
	before := hits.Load()
	for _, method := range []string{"TRACE", "CONNECT", "PURGE", "FOO"} {
		if _, err := writes.Replay(context.Background(),
			models.Exchange{IdentityLabel: "alice", Method: method, URL: srv.URL + "/x"}, bob); err == nil {
			t.Errorf("unknown verb %s accepted under write opt-in", method)
		}
	}
	if hits.Load() != before {
		t.Fatalf("refused unknown verbs sent traffic: %d hits", hits.Load()-before)
	}
}
