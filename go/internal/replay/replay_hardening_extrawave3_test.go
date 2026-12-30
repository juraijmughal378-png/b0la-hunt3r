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
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A safe first _method must not hide a later write verb:
// frameworks disagree on first-vs-last duplicate parameter
// wins, and on query-vs-body precedence, so every spelling
// present must be gated. Uppercase _METHOD in a form body
// and ';'-separated query pairs count too.
func TestExtraWave3MethodTunnelDuplicatesGated(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	cases := []models.Exchange{
		{Method: "GET", URL: srv.URL + "/x?_method=GET&_method=DELETE"},
		{Method: "GET", URL: srv.URL + "/x?_method=GET", RequestBody: "_method=DELETE"},
		{Method: "GET", URL: srv.URL + "/x", RequestBody: "_METHOD=DELETE"},
		{Method: "GET", URL: srv.URL + "/x", RequestBody: "_method=GET&_method=PUT"},
		{Method: "GET", URL: srv.URL + "/x?a=1;_method=DELETE"},
		{Method: "GET", URL: srv.URL + "/x?_METHOD=PATCH"},
	}
	for i, rec := range cases {
		rec.IdentityLabel = "alice"
		_, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"})
		if !errors.Is(err, ErrMethodNotAllowed) {
			t.Errorf("case %d (%s body %q): err = %v, want ErrMethodNotAllowed", i, rec.URL, rec.RequestBody, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("tunneled writes sent traffic: %d hits", hits.Load())
	}
	// Safe duplicates stay allowed.
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/x?_method=GET&_method=HEAD", RequestBody: "_method=OPTIONS"}
	if _, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"}); err != nil {
		t.Fatalf("safe _method duplicates refused: %v", err)
	}
}

// A Location value that merely contains "url=" later in its
// query must be scrubbed whole; only a Refresh delay prefix
// may be preserved verbatim.
func TestExtraWave3TraceLocationURLPrefixNotPreserved(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://user:LOCSECRET@127.0.0.1/x?token=TOKSECRET&url=/home")
		w.Header().Set("Content-Location", "/x/"+marker+"?next=url=/y")
		w.Header().Set("Refresh", "0; url=http://user:REFSECRET@127.0.0.1/x?token=REFTOK")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	res, err := e.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"},
		models.Identity{Label: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	for _, secret := range []string{"LOCSECRET", "TOKSECRET", "REFSECRET", "REFTOK", marker} {
		if strings.Contains(trace, secret) {
			t.Errorf("trace leaks %q: %s", secret, trace)
		}
	}
	if !strings.HasPrefix(res.Trace.ResponseHeaders["Refresh"], "0; url=") {
		t.Errorf("refresh delay prefix lost: %q", res.Trace.ResponseHeaders["Refresh"])
	}
}

// Fused / British auth spellings are auth material too.
func TestExtraWave3AuthShapedFusedSpellings(t *testing.T) {
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range []string{"X-Authentication", "Authorisation", "X-Secretkey", "X-Authkey", "X-Sessionkey"} {
			got[name] = r.Header.Get(name)
		}
		// secretkey= in the recorded URL is refused as a
		// credential carrier since lane E 2026-12-30, so
		// Q3 rides the response side for trace redaction.
		w.Header().Set("X-Note", "secretkey=Q3SECRET")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/x?authentication=Q1SECRET&authorisation=Q2SECRET&oauth=Q4SECRET",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X-Authentication", Present: true, Value: "H1SECRET"},
			{Name: "Authorisation", Present: true, Value: "H2SECRET"},
			{Name: "X-Secretkey", Present: true, Value: "H3SECRET"},
			{Name: "X-Authkey", Present: true, Value: "H4SECRET"},
			{Name: "X-Sessionkey", Present: true, Value: "H5SECRET"},
		},
	}
	res, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range got {
		if v != "" {
			t.Errorf("owner header %s carried: %q", name, v)
		}
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	for _, secret := range []string{"H1SECRET", "H2SECRET", "H3SECRET", "H4SECRET", "H5SECRET",
		"Q1SECRET", "Q2SECRET", "Q3SECRET", "Q4SECRET"} {
		if strings.Contains(trace, secret) {
			t.Errorf("trace leaks %q: %s", secret, trace)
		}
	}
}

// A backwards clock step must not turn the rate limiter
// into an hour-long sleep, and an already-cancelled
// context must be refused before throttling or traffic.
func TestExtraWave3ThrottleClockSkewAndCancelledContext(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	base := time.Unix(1_700_000_000, 0)
	calls := 0
	var slept []time.Duration
	e := NewEngine(Options{
		MinInterval: 250 * time.Millisecond,
		Now: func() time.Time {
			calls++
			if calls <= 3 { // first replay: throttle + start + end
				return base
			}
			return base.Add(-time.Hour) // clock stepped backwards
		},
		Sleep: func(d time.Duration) { slept = append(slept, d) },
	})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	if _, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"}); err != nil {
		t.Fatal(err)
	}
	for _, d := range slept {
		if d > 250*time.Millisecond {
			t.Fatalf("backwards clock caused sleep %v over the 250ms interval", d)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	before := hits.Load()
	slept = nil
	e2 := NewEngine(Options{
		MinInterval: time.Hour,
		Sleep:       func(d time.Duration) { slept = append(slept, d) },
	})
	// Prime the limiter so a throttle wait would be due.
	if _, err := e2.Replay(context.Background(), rec, models.Identity{Label: "bob"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e2.Replay(ctx, rec, models.Identity{Label: "bob"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled replay err = %v, want context.Canceled", err)
	}
	if len(slept) != 0 {
		t.Fatalf("cancelled replay slept %v before refusing", slept)
	}
	if hits.Load() != before+1 {
		t.Fatalf("cancelled replay sent traffic: hits %d", hits.Load())
	}
}

// A recorded URL in opaque form (bare host:port, which the
// scope guard accepts) must not leak its credential query
// through the transport error or the trace.
func TestExtraWave3OpaqueURLSecretsScrubbed(t *testing.T) {
	e := NewEngine(Options{MinInterval: -1})
	res, err := e.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: "localhost:3000/x?token=OPAQUESECRET&next=/y"},
		models.Identity{Label: "bob"})
	if err == nil {
		t.Fatal("credential carrier URL replayed; want refusal (2026-12-27)")
	}
	blob := err.Error() + " " + res.TransportErr + " " + res.Trace.URL
	if strings.Contains(blob, "OPAQUESECRET") {
		t.Fatalf("opaque URL secret leaked: %q", blob)
	}
	_ = res
}

// One poisoned recorded header value (control bytes the
// transport rejects) must be dropped, not kill the whole
// replay; unsafe identity material is refused up front,
// including case-duplicate auth headers whose winner would
// otherwise be map-iteration random.
func TestExtraWave3PoisonedRecordedHeaderAndIdentityMaterial(t *testing.T) {
	var gotCustom string
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotCustom = r.Header.Get("X-Custom")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X-Custom", Present: true, Value: "a\x7fb"},
			{Name: "X-Other", Present: true, Value: "a\x01b"},
		},
	}
	res, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if res.TransportErr != "" || res.Exchange.Status != 200 {
		t.Fatalf("poisoned recorded header killed replay: %+v", res)
	}
	if gotCustom != "" {
		t.Fatalf("control-byte header value sent: %q", gotCustom)
	}

	bad := []models.Identity{
		{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer a\x01b"}},
		{Label: "bob", AuthHeaders: map[string]string{
			"Authorization": "Bearer A", "authorization": "Bearer B"}},
		{Label: "bob", Cookies: map[string]string{"bad:name": "v"}},
		{Label: "bob", Cookies: map[string]string{"session": "a\x7fb"}},
	}
	before := hits.Load()
	for _, id := range bad {
		if _, err := e.Replay(context.Background(),
			models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}, id); err == nil {
			t.Errorf("unsafe identity material accepted: %+v", id)
		}
	}
	if hits.Load() != before {
		t.Fatal("invalid identity material sent traffic")
	}
}

// ReplayFresh must actually bust the cache: a pre-existing
// buster parameter is replaced (first-value-wins servers
// would keep the stale one), and two fresh replays at the
// same clock reading still get distinct busters.
func TestExtraWave3ReplayFreshBusterReplacedAndUnique(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	fixed := time.Unix(1_700_000_000, 123)
	e := NewEngine(Options{MinInterval: -1, Now: func() time.Time { return fixed }})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/x?b0la_cache_buster=stale&page=2"}
	for i := 0; i < 2; i++ {
		if _, err := e.ReplayFresh(context.Background(), rec, models.Identity{Label: "bob"}); err != nil {
			t.Fatal(err)
		}
	}
	if len(queries) != 2 {
		t.Fatalf("queries = %v", queries)
	}
	if queries[0] == queries[1] {
		t.Fatalf("identical cache busters at same clock reading: %q", queries[0])
	}
	for _, q := range queries {
		if strings.Count(q, "b0la_cache_buster=") != 1 || strings.Contains(q, "stale") {
			t.Fatalf("stale buster not replaced exactly once: %q", q)
		}
		if !strings.Contains(q, "page=2") {
			t.Fatalf("recorded query lost: %q", q)
		}
	}
}
