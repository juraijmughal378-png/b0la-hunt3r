package replay

// Hardening wave 16 (2026-12-16): adversarial FP/TP,
// boundary, unicode and huge-input cases. Every
// behaviour change was confirmed failing first.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A recorded method-override header would turn a
// "non-destructive" GET replay into a DELETE on servers
// honouring it; credential-shaped recorded headers must
// neither ride along nor show in the trace.
func TestHardeningRecordedHeadersNotCarried(t *testing.T) {
	var gotOverride, gotCred, gotRange atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOverride.Store(r.Header.Get("X-HTTP-Method-Override"))
		gotCred.Store(r.Header.Get("X-Credential") + r.Header.Get("X-Signature") + r.Header.Get("X-Api_Key"))
		gotRange.Store(r.Header.Get("Range"))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	rec := models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/api/notes/1",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X-HTTP-Method-Override", Present: true, Value: "DELETE"},
			{Name: "X-Credential", Present: true, Value: "cred-1"},
			{Name: "X-Signature", Present: true, Value: "sig-1"},
			{Name: "X-Api_Key", Present: true, Value: "key-1"},
			{Name: "Range", Present: true, Value: "bytes=0-10"},
			{Name: "Accept", Present: true, Value: "application/json"},
		},
	}
	res, err := fastEngine().Replay(context.Background(), rec, bob)
	if err != nil {
		t.Fatal(err)
	}
	if gotOverride.Load() != "" || gotCred.Load() != "" || gotRange.Load() != "" {
		t.Errorf("unsafe recorded headers carried: override=%q cred=%q range=%q",
			gotOverride.Load(), gotCred.Load(), gotRange.Load())
	}
	for name, v := range res.Trace.RequestHeaders {
		for _, secret := range []string{"cred-1", "sig-1", "key-1"} {
			if strings.Contains(v, secret) {
				t.Errorf("trace header %s leaks %q", name, secret)
			}
		}
	}
	if res.Trace.RequestHeaders["Accept"] != "application/json" {
		t.Errorf("ordinary header lost from trace: %v", res.Trace.RequestHeaders)
	}
}

// The trace is log/evidence-safe: userinfo and
// credential query/fragment values in the recorded URL
// must not survive into it.
func TestHardeningTraceURLScrubbed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	// (Scope already refuses userinfo URLs outright.)
	u := srv.URL + "/api/notes/1?access_token=tok-123&view=full#session=abc"
	res, err := fastEngine().Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: u}, bob)
	if err == nil {
		t.Fatal("credential carrier URL replayed; want refusal (2026-12-27)")
	}
	_ = res
	return
	for _, secret := range []string{"tok-123", "session=abc"} {
		if strings.Contains(res.Trace.URL, secret) {
			t.Errorf("trace URL %q leaks %q", res.Trace.URL, secret)
		}
	}
	if !strings.Contains(res.Trace.URL, "view=full") {
		t.Errorf("trace URL %q lost ordinary query", res.Trace.URL)
	}
}

// ReplayFresh's cache-buster must land in the query the
// server sees, even when the recorded URL carries a
// fragment (a buster appended after '#' is never sent).
func TestHardeningReplayFreshFragment(t *testing.T) {
	var gotQuery atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery.Store(r.URL.RawQuery)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	for _, suffix := range []string{"/api/notes/1#section", "/api/notes/1?view=full#section", "/api/notes/1?"} {
		if _, err := fastEngine().ReplayFresh(context.Background(),
			models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + suffix}, bob); err != nil {
			t.Fatal(err)
		}
		if q, _ := gotQuery.Load().(string); !strings.Contains(q, "b0la_cache_buster=") {
			t.Errorf("ReplayFresh(%q): server query %q has no cache buster", suffix, q)
		}
	}
}

// Method spelling is normalised the same way everywhere:
// padded/lowercase safe methods are safe, padded writes
// are still writes, and a huge/unicode method is refused
// before traffic rather than sent.
func TestHardeningMethodSpellings(t *testing.T) {
	for _, m := range []string{"GET", " get ", "Head", "\tOPTIONS\n"} {
		if !NonDestructive(m) {
			t.Errorf("NonDestructive(%q) = false, want true", m)
		}
	}
	for _, m := range []string{" delete ", "PoSt", "", "GÉT", strings.Repeat("G", 10000)} {
		if NonDestructive(m) {
			t.Errorf("NonDestructive(%q) = true, want false", m)
		}
	}
}

func TestEngineDefaultTimeout(t *testing.T) {
	e := NewEngine(Options{})
	if e.client.Timeout != 30*time.Second {
		t.Fatalf("timeout = %v, want 30s", e.client.Timeout)
	}
	custom := NewEngine(Options{Client: &http.Client{Timeout: 5 * time.Second}})
	if custom.client.Timeout != 5*time.Second {
		t.Fatalf("custom timeout overwritten: %v", custom.client.Timeout)
	}
}
