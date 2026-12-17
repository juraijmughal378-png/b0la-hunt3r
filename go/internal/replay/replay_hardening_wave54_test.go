package replay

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

func TestWave54LabelPaddingSameIdentityRefused(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	for _, label := range []string{" alice ", "alice\nFAKE", "\talice"} {
		if _, err := e.Replay(context.Background(), rec, models.Identity{Label: label}); err == nil {
			t.Fatalf("replay as %q of alice's recording accepted", label)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("refused replays sent traffic: %d hits", hits.Load())
	}
	res, err := e.Replay(context.Background(), rec, models.Identity{Label: " bob "})
	if err != nil {
		t.Fatal(err)
	}
	if res.AccessedAs != "bob" || res.OwnerLabel != "alice" {
		t.Fatalf("labels not normalised: %+v", res)
	}
}

// CamelCase auth-shaped recorded headers must neither be
// carried into B's replay nor shown in the trace, and
// camelCase credential query parameters must be redacted
// from the trace URL.
func TestWave54CamelCaseAuthNotCarriedOrTraced(t *testing.T) {
	var gotAuthToken, gotSession, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthToken = r.Header.Get("AuthToken")
		gotSession = r.Header.Get("SessionId")
		gotMethod = r.Header.Get("X-HTTP-Method")
		w.Header().Set("ETag", "b0la-canary-0123456789abcdef0123456789abcdef")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/x?accessToken=QUERYSECRET&sessionId=SIDSECRET&clientSecret=CSSECRET",
		RequestHeaders: []models.HeaderRecord{
			{Name: "AuthToken", Present: true, Value: "OWNERSECRET"},
			{Name: "SessionId", Present: true, Value: "OWNERSESSION"},
			{Name: "X-HTTP-Method", Present: true, Value: "DELETE"},
			{Name: "Content-Type", Present: true, Value: "application/json"},
		},
	}
	res, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if gotAuthToken != "" || gotSession != "" || gotMethod != "" {
		t.Fatalf("owner material carried: authToken=%q session=%q method=%q", gotAuthToken, gotSession, gotMethod)
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	for _, secret := range []string{"OWNERSECRET", "OWNERSESSION", "QUERYSECRET", "SIDSECRET", "CSSECRET",
		"b0la-canary-0123456789abcdef0123456789abcdef"} {
		if strings.Contains(trace, secret) {
			t.Fatalf("trace leaks %q: %s", secret, trace)
		}
	}
}

func TestWave54OversizeResponseNotJudged(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("x", MaxResponseBytes+100))
	}))
	defer big.Close()
	e := NewEngine(Options{MinInterval: -1})
	res, err := e.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: big.URL},
		models.Identity{Label: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if res.TransportErr == "" {
		t.Fatal("oversized response silently truncated with no transport error")
	}
	if len(res.Exchange.ResponseBody) > MaxResponseBytes {
		t.Fatalf("body %d bytes over cap", len(res.Exchange.ResponseBody))
	}
}

func TestWave54IdentityMaterialValidated(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	bad := []models.Identity{
		{Label: "bob", Cookies: map[string]string{"session": "a; admin=1"}},
		{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer x\r\nInjected: 1"}},
		{Label: "bob", AuthHeaders: map[string]string{"Bad Header": "x"}},
	}
	for _, id := range bad {
		if _, err := e.Replay(context.Background(), rec, id); err == nil {
			t.Fatalf("unsafe identity material accepted: %+v", id)
		} else if strings.Contains(err.Error(), "admin=1") || strings.Contains(err.Error(), "Injected") {
			t.Fatalf("error leaks material value: %v", err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("invalid material sent traffic: %d hits", hits.Load())
	}
}

func TestWave54ScrubErrMarkerAndFragment(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	msg := scrubErr(
		fmt.Errorf("dial http://127.0.0.1/x?token=SECRET failed for %s", marker),
		"http://127.0.0.1/x?token=SECRET#frag")
	if strings.Contains(msg, marker) || strings.Contains(msg, "token=SECRET") {
		t.Fatalf("scrubbed error leaks: %q", msg)
	}
	if !strings.Contains(msg, "canary-sha256:") {
		t.Fatalf("marker not hashed in error: %q", msg)
	}
}
