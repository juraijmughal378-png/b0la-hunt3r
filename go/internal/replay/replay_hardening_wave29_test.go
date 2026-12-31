package replay

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// B's own auth material must be redacted in the trace by
// virtue of being supplied as AuthHeaders, whatever its
// name; owner headers in OAuth/HMAC/SID/digit-split
// spellings must not be carried; credential query and
// matrix parameters in those spellings (including a
// percent-encoded matrix name) must not reach the trace.
func TestWave29CustomIdentityAuthAndAuthSpellings(t *testing.T) {
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, n := range []string{"X-OAuth", "X-Hmac", "X-Sid", "Phpsessid", "Session2id", "Secret2key", "X-Access"} {
			got[n] = r.Header.Get(n)
		}
		w.Header().Set("X-Note", "code=ENCMATRIXSECRET code=QSID code=QAUTHCODE")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		// code= spellings are refused as credential
		// carriers since wave3 lane B; they ride the
		// response header above for trace redaction.
		URL: srv.URL + "/x;oauth=MATRIXSECRET?oauth=QOAUTH&digest=QHMAC&saml=QSAML&view=full",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X-OAuth", Present: true, Value: "OWNEROAUTH"},
			{Name: "X-Hmac", Present: true, Value: "OWNERHMAC"},
			{Name: "X-Sid", Present: true, Value: "OWNERSID"},
			{Name: "PHPSESSID", Present: true, Value: "OWNERPHP"},
			{Name: "Session2Id", Present: true, Value: "OWNERSESS2"},
			{Name: "Secret2Key", Present: true, Value: "OWNERSECRET2"},
		},
	}
	res, err := e.Replay(context.Background(), rec, models.Identity{
		Label: "bob",
		AuthHeaders: map[string]string{
			"X-Access": "BOBCUSTOMSECRET",
			"X-OAuth":  "BOBOAUTHSECRET",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Only B's material on the wire.
	if got["X-Access"] != "BOBCUSTOMSECRET" || got["X-OAuth"] != "BOBOAUTHSECRET" {
		t.Fatalf("bob auth not sent: %v", got)
	}
	for _, n := range []string{"X-Hmac", "X-Sid", "Phpsessid", "Session2id", "Secret2key"} {
		if got[n] != "" {
			t.Errorf("owner header %s carried: %q", n, got[n])
		}
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	for _, secret := range []string{
		"BOBCUSTOMSECRET", "BOBOAUTHSECRET", "OWNEROAUTH", "OWNERHMAC",
		"OWNERSID", "OWNERPHP", "OWNERSESS2", "OWNERSECRET2",
		"MATRIXSECRET", "ENCMATRIXSECRET", "QOAUTH", "QHMAC", "QSID",
		"QAUTHCODE", "QSAML",
	} {
		if strings.Contains(trace, secret) {
			t.Errorf("trace leaks %q: %s", secret, trace)
		}
	}
	if !strings.Contains(res.Trace.URL, "view=full") {
		t.Errorf("ordinary query lost: %q", res.Trace.URL)
	}
}

// Trusted-proxy identity/group/tenant assertions and
// client-IP spoofing headers from the owner's recording
// must not steer or attribute B's replay; a recorded
// Content-Encoding must not corrupt a plain recorded body.
func TestWave29ProxyIdentityAndIPSpoofNotCarried(t *testing.T) {
	names := []string{
		"X-Forwarded-Preferred-Username", "X-Forwarded-Groups",
		"X-Remote-Groups", "X-Remote-Email", "X-Tenant-Id",
		"Cf-Connecting-Ip", "X-Real-Ip", "True-Client-Ip",
		"X-Client-Ip", "X-Forwarded-Port", "X-Original-Host",
		"Content-Encoding", "Via",
	}
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, n := range names {
			got[n] = r.Header.Get(n)
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	for _, n := range names {
		rec.RequestHeaders = append(rec.RequestHeaders,
			models.HeaderRecord{Name: n, Present: true, Value: "OWNERVAL-" + n})
	}
	res, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if got[n] != "" {
			t.Errorf("recorded %s carried: %q", n, got[n])
		}
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	if strings.Contains(trace, "OWNERVAL-") {
		t.Errorf("trace leaks recorded proxy/identity values: %s", trace)
	}
}

// URL-bearing headers beyond Location (Link, CSP
// report-uri, custom redirect) and credential fields in
// trace bodies must not leak secrets; the exchange bodies
// stay raw for the oracle.
func TestWave29TraceHeaderAndBodySecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<http://user:LINKPASS@127.0.0.1/x?token=LINKTOK>; rel="next"`)
		w.Header().Set("Content-Security-Policy", "report-uri https://127.0.0.1/r?token=CSPTOK")
		w.Header().Set("X-Custom-Redirect", "https://user:CUSTPASS@127.0.0.1/x?secret=CUSTTOK")
		fmt.Fprint(w, `{"access_token":"a\"RESPTOK","note":"ok"}`)
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x",
		RequestBody: `{"note":"ok"}&x=1`, // credential carriers refused at engine (2026-12-27)
	}
	res, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	for _, secret := range []string{
		"LINKPASS", "LINKTOK", "CSPTOK", "CUSTPASS", "CUSTTOK",
		"RESPTOK",
	} {
		if strings.Contains(trace, secret) {
			t.Errorf("trace leaks %q: %s", secret, trace)
		}
	}
	if !strings.Contains(res.Exchange.ResponseBody, "RESPTOK") {
		t.Errorf("exchange bodies must stay raw for the oracle: %+v", res.Exchange)
	}
	if !strings.Contains(res.Trace.ResponseBody, `"note":"ok"`) {
		t.Errorf("ordinary trace body lost: %q", res.Trace.ResponseBody)
	}
}

// Queued replays must each get their own slot: with a
// fixed clock the waits grow by one interval per queued
// send instead of collapsing onto the same slot, and a
// zero-valued clock must not disable the limiter.
func TestWave29ThrottleQueueAndZeroClock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	for _, tc := range []struct {
		name string
		now  time.Time
	}{
		{"fixed", time.Unix(1_700_000_000, 0)},
		{"zero", time.Time{}},
	} {
		var mu sync.Mutex
		var slept []time.Duration
		e := NewEngine(Options{
			MinInterval: 250 * time.Millisecond,
			Now:         func() time.Time { return tc.now },
			Sleep: func(d time.Duration) {
				mu.Lock()
				slept = append(slept, d)
				mu.Unlock()
			},
		})
		for i := 0; i < 4; i++ {
			if _, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"}); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
		}
		want := []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, 750 * time.Millisecond}
		if fmt.Sprint(slept) != fmt.Sprint(want) {
			t.Errorf("%s clock sleeps = %v, want queued %v", tc.name, slept, want)
		}
	}
}

// Cancelling during the throttle wait must return
// promptly, before traffic, not after the full interval.
func TestWave29ThrottleCancelDuringWait(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: 30 * time.Second})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	if _, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := e.Replay(ctx, rec, models.Identity{Label: "bob"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("cancel during throttle took %v", elapsed)
	}
	if hits.Load() != 1 {
		t.Fatalf("cancelled replay sent traffic: %d hits", hits.Load())
	}
}

// Ambiguous or silently-mangled identity material is
// refused before traffic; a method-override header in
// the identity material cannot smuggle a write past the
// opt-in; _method tunnels in JSON/array/unknown-verb
// spellings are gated like the plain form.
func TestWave29IdentityAmbiguityAndTunnelSpellings(t *testing.T) {
	var hits atomic.Int32
	var gotOverride string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotOverride = r.Header.Get("X-Http-Method-Override")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	bad := []models.Identity{
		{Label: "bob", Cookies: map[string]string{"session": "a", "Session": "b"}},
		{Label: "bob", Cookies: map[string]string{"session": `a"b`}},
		{Label: "bob", Cookies: map[string]string{"session": `a\b`}},
		{Label: "bob", Cookies: map[string]string{"session": "café"}},
		{Label: "bob", AuthHeaders: map[string]string{
			"X-Api-Key": "one", "X_Api_Key": "two"}},
		{Label: "bob", AuthHeaders: map[string]string{
			"X-HTTP-Method-Override": "DELETE"}},
	}
	for i, id := range bad {
		if _, err := e.Replay(context.Background(), rec, id); err == nil {
			t.Errorf("bad identity %d accepted: %+v", i, id)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("refused identities sent traffic: %d hits", hits.Load())
	}
	// Under the write opt-in the override header is the
	// operator's explicit choice and goes through.
	writes := NewEngine(Options{MinInterval: -1, AllowStateChanging: true})
	if _, err := writes.Replay(context.Background(), rec, models.Identity{
		Label:       "bob",
		AuthHeaders: map[string]string{"X-HTTP-Method-Override": "DELETE"},
	}); err != nil {
		t.Fatal(err)
	}
	if gotOverride != "DELETE" {
		t.Fatalf("override header under opt-in = %q", gotOverride)
	}
	// Tunnel spellings.
	tunnels := []models.Exchange{
		{Method: "GET", URL: srv.URL + "/x", RequestBody: `{"_method":"DELETE"}`},
		{Method: "GET", URL: srv.URL + "/x?_method[]=DELETE"},
		{Method: "GET", URL: srv.URL + "/x", RequestBody: "_method[]=PUT"},
	}
	for i, tr := range tunnels {
		tr.IdentityLabel = "alice"
		if _, err := e.Replay(context.Background(), tr, models.Identity{Label: "bob"}); !errors.Is(err, ErrMethodNotAllowed) {
			t.Errorf("tunnel %d err = %v, want ErrMethodNotAllowed", i, err)
		}
	}
	// Unknown tunnelled verbs stay refused even under the
	// write opt-in, like unknown outer verbs.
	purge := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/x?_method=PURGE"}
	if _, err := writes.Replay(context.Background(), purge, models.Identity{Label: "bob"}); !errors.Is(err, ErrMethodNotAllowed) {
		t.Errorf("tunneled PURGE under opt-in err = %v, want ErrMethodNotAllowed", err)
	}
}

// A caller-supplied client must not smuggle owner cookies
// in through its jar, and a negative timeout must not
// disable the hang guard.
func TestWave29ClientJarStrippedAndTimeoutFloor(t *testing.T) {
	var gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: "OWNERJARSECRET"}})
	custom := &http.Client{Jar: jar, Timeout: -time.Second}
	e := NewEngine(Options{MinInterval: -1, Client: custom})
	if e.client.Jar != nil {
		t.Fatal("engine kept caller jar")
	}
	if e.client.Timeout != 30*time.Second {
		t.Fatalf("negative timeout kept: %v", e.client.Timeout)
	}
	if custom.Jar == nil {
		t.Fatal("caller's client mutated")
	}
	res, err := e.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"},
		models.Identity{Label: "bob", Cookies: map[string]string{"session": "bobvalue"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(gotCookie, "OWNERJARSECRET") {
		t.Fatalf("jar cookie sent: %q", gotCookie)
	}
	if !strings.Contains(gotCookie, "bobvalue") {
		t.Fatalf("bob cookie missing: %q", gotCookie)
	}
	if strings.Contains(fmt.Sprintf("%+v", res.Trace), "OWNERJARSECRET") {
		t.Fatal("trace leaks jar secret")
	}
}

// A backwards clock step during a replay must not report
// a negative duration.
func TestWave29DurationNotNegative(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	base := time.Unix(1_700_000_000, 0)
	calls := 0
	e := NewEngine(Options{
		MinInterval: -1,
		Now: func() time.Time {
			calls++
			if calls == 1 { // start
				return base.Add(time.Hour)
			}
			return base // end, clock stepped backwards
		},
	})
	res, err := e.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"},
		models.Identity{Label: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if res.DurationNanos < 0 {
		t.Fatalf("negative duration %d", res.DurationNanos)
	}
}
