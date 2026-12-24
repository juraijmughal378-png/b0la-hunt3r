package replay

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Wave 14A: the allowlist is a snapshot taken at
// construction. Widening the caller's Scope afterwards
// must not widen a live engine (or race its checks),
// and narrowing it must not silently change the engine
// the operator built — the crawl package already owns
// its copy; replay aliased the caller's map.
func TestWave14AScopeSnapshotAtConstruction(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]

	caller := scope.NewScope("127.0.0.1")
	e := NewEngine(Options{MinInterval: -1, Scope: caller})
	// Widen after construction: localhost was not
	// allowlisted when the engine was built.
	caller.AllowedHosts["localhost"] = true
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "http://localhost:" + port + "/x"}
	if _, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"}); err == nil {
		t.Fatal("replay to host allowlisted only after construction accepted")
	}
	if err := e.CheckScope(rec.URL); err == nil {
		t.Fatal("CheckScope accepted host allowlisted only after construction")
	}
	if hits.Load() != 0 {
		t.Fatalf("server hit %d times, want refusal before traffic", hits.Load())
	}

	// Narrow after construction: the snapshot stands.
	caller2 := scope.NewScope("127.0.0.1")
	e2 := NewEngine(Options{MinInterval: -1, Scope: caller2})
	delete(caller2.AllowedHosts, "127.0.0.1")
	rec2 := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	res, err := e2.Replay(context.Background(), rec2, models.Identity{Label: "bob"})
	if err != nil || res.Exchange.Status != 200 {
		t.Fatalf("snapshot replay after caller narrowing: err=%v status=%d", err, res.Exchange.Status)
	}
}

// Wave 14A: a caller-supplied client must not route the
// replay (with identity B's auth) through a proxy
// outside the allowlist. A preset Proxy on a supplied
// *http.Transport is dropped on a clone, later caller
// mutation of that transport cannot rewire the engine,
// and a nil Transport must not fall back to
// http.DefaultTransport (environment proxy).
func TestWave14ACustomClientProxyNotUsed(t *testing.T) {
	var proxyHits, targetHits atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		fmt.Fprint(w, "via proxy")
	}))
	defer proxy.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		fmt.Fprint(w, "direct")
	}))
	defer target.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: target.URL + "/x"}
	bob := models.Identity{Label: "bob",
		AuthHeaders: map[string]string{"Authorization": "Bearer bobvalue"}}

	preset := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	e := NewEngine(Options{MinInterval: -1, Client: &http.Client{Transport: preset}})
	res, err := e.Replay(context.Background(), rec, bob)
	if err != nil || res.Exchange.ResponseBody != "direct" {
		t.Fatalf("preset-proxy replay: err=%v body=%q", err, res.Exchange.ResponseBody)
	}
	if preset.Proxy == nil {
		t.Fatal("caller's transport mutated")
	}

	rewired := &http.Transport{}
	e2 := NewEngine(Options{MinInterval: -1, Client: &http.Client{Transport: rewired}})
	rewired.Proxy = http.ProxyURL(proxyURL) // after construction
	res, err = e2.Replay(context.Background(), rec, bob)
	if err != nil || res.Exchange.ResponseBody != "direct" {
		t.Fatalf("rewired-transport replay: err=%v body=%q", err, res.Exchange.ResponseBody)
	}

	e3 := NewEngine(Options{MinInterval: -1,
		Client: &http.Client{Timeout: 5 * time.Second}}) // Transport nil
	if e3.client.Transport == nil {
		t.Fatal("nil Transport kept: falls back to DefaultTransport environment proxy")
	}
	res, err = e3.Replay(context.Background(), rec, bob)
	if err != nil || res.Exchange.ResponseBody != "direct" {
		t.Fatalf("nil-transport replay: err=%v body=%q", err, res.Exchange.ResponseBody)
	}

	if proxyHits.Load() != 0 {
		t.Fatalf("proxy hit %d times, want direct-only replay", proxyHits.Load())
	}
	if targetHits.Load() != 3 {
		t.Fatalf("target hit %d times, want 3", targetHits.Load())
	}
}

// Wave 14A: a redirect out of the allowlist is captured,
// never followed — even when the caller's client would
// happily follow it — for safe and write-opted-in verbs
// alike, and the Location secret stays out of the trace.
func TestWave14ARedirectOutOfAllowlistNeverFollowed(t *testing.T) {
	var bHits atomic.Int64
	bSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bHits.Add(1)
		fmt.Fprint(w, "outside")
	}))
	defer bSrv.Close()
	bPort := bSrv.URL[strings.LastIndex(bSrv.URL, ":")+1:]
	// localhost is deliberately not on this allowlist.
	location := "http://localhost:" + bPort + "/x?token=SECRETVALUE14A"
	aSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", location)
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusPermanentRedirect)
			return
		}
		w.WriteHeader(http.StatusFound)
	}))
	defer aSrv.Close()

	permissive := func(req *http.Request, via []*http.Request) error { return nil }
	caller := &http.Client{CheckRedirect: permissive}
	e := NewEngine(Options{MinInterval: -1, Scope: scope.NewScope("127.0.0.1"),
		Client: caller})
	bob := models.Identity{Label: "bob",
		AuthHeaders: map[string]string{"Authorization": "Bearer bobvalue"}}
	res, err := e.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: aSrv.URL + "/x"}, bob)
	if err != nil {
		t.Fatal(err)
	}
	if res.Exchange.Status != http.StatusFound || res.TransportErr != "" {
		t.Fatalf("redirect not captured as-is: status=%d err=%q",
			res.Exchange.Status, res.TransportErr)
	}
	if strings.Contains(fmt.Sprintf("%+v", res.Trace), "SECRETVALUE14A") {
		t.Fatalf("trace leaks Location secret: %+v", res.Trace)
	}
	if caller.CheckRedirect == nil ||
		caller.CheckRedirect(&http.Request{}, nil) != nil {
		t.Fatal("caller's client mutated")
	}

	writes := NewEngine(Options{MinInterval: -1, AllowStateChanging: true,
		Scope: scope.NewScope("127.0.0.1"), Client: &http.Client{CheckRedirect: permissive}})
	res, err = writes.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "POST", URL: aSrv.URL + "/x"}, bob)
	if err != nil {
		t.Fatal(err)
	}
	if res.Exchange.Status != http.StatusPermanentRedirect {
		t.Fatalf("308 not captured as-is: status=%d", res.Exchange.Status)
	}
	if bHits.Load() != 0 {
		t.Fatalf("out-of-allowlist redirect target hit %d times", bHits.Load())
	}
}

type wave14ARoundTripper struct{ hits atomic.Int64 }

func (rt *wave14ARoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.hits.Add(1)
	return &http.Response{
		StatusCode: 200, Status: "200 OK", Proto: "HTTP/1.1",
		ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header),
		Body: io.NopCloser(strings.NewReader("ok")), Request: req,
	}, nil
}

// Wave 14A: the allowlist is re-checked at send time, at
// the transport seam, so no client path (a future
// redirect-following caller, a rewritten request URL)
// can put traffic outside it. In-scope custom transports
// keep working.
func TestWave14ASendTimeScopeGuard(t *testing.T) {
	inner := &wave14ARoundTripper{}
	e := NewEngine(Options{MinInterval: -1, Scope: scope.NewScope("127.0.0.1"),
		Client: &http.Client{Transport: inner}})
	for _, raw := range []string{
		"http://evil.example/x?token=SECRETVALUE14A",
		"ftp://127.0.0.1/x",
		"http://user:pass@127.0.0.1/x",
		"localhost:3000/x",
	} {
		req, err := http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := e.client.Transport.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
			t.Errorf("RoundTrip(%q) accepted at send time", raw)
		} else if strings.Contains(err.Error(), "SECRETVALUE14A") {
			t.Errorf("RoundTrip(%q) error leaks secret: %v", raw, err)
		}
	}
	// A Host override naming another vhost is refused
	// even though the URL itself is in scope.
	hostReq, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:3000/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	hostReq.Host = "evil.example"
	if resp, err := e.client.Transport.RoundTrip(hostReq); err == nil {
		resp.Body.Close()
		t.Error("RoundTrip with out-of-scope Host override accepted")
	}
	if inner.hits.Load() != 0 {
		t.Fatalf("inner transport hit %d times for refused URLs", inner.hits.Load())
	}
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:3000/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := e.client.Transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("in-scope RoundTrip refused: %v", err)
	}
	resp.Body.Close()
	if inner.hits.Load() != 1 {
		t.Fatalf("inner transport hit %d times, want 1", inner.hits.Load())
	}
}

// Wave 14A: dot-spelled routing/identity headers are the
// same headers to CGI-style servers (X.Forwarded.User
// becomes HTTP_X_FORWARDED_USER, exactly like the hyphen
// spelling), and singular/bare tenancy-assertion names
// (X-Role, Tenant-Id, X-Customer-Id, ...) scope the
// server to identity A's tenant just as X-Tenant-Id
// does. None may ride from A's recording into B's
// replay; a benign recorded header still carries.
func TestWave14ADotAndTenancyAssertionHeadersNotCarried(t *testing.T) {
	var got http.Header
	var gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		gotMethod = r.Method
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X.Forwarded.User", Present: true, Value: "alice"},
			{Name: "X.Original.Url", Present: true, Value: "/admin"},
			{Name: "X.Http.Method.Override", Present: true, Value: "DELETE"},
			{Name: "X-Role", Present: true, Value: "admin"},
			{Name: "X-Group", Present: true, Value: "admins"},
			{Name: "Tenant-Id", Present: true, Value: "alice-tenant"},
			{Name: "X-Customer-Id", Present: true, Value: "alice-customer"},
			{Name: "X-Workspace-Id", Present: true, Value: "alice-workspace"},
			{Name: "X-Actor-Id", Present: true, Value: "alice"},
			{Name: "X-Username", Present: true, Value: "alice"},
			{Name: "X-Custom", Present: true, Value: "keepme"},
			{Name: "Accept-Language", Present: true, Value: "en"},
		}}
	if _, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"}); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodGet {
		t.Fatalf("method = %s, want GET", gotMethod)
	}
	for _, name := range []string{
		"X.Forwarded.User", "X.Original.Url", "X.Http.Method.Override",
		"X-Role", "X-Group", "Tenant-Id", "X-Customer-Id",
		"X-Workspace-Id", "X-Actor-Id", "X-Username",
	} {
		if v := got.Get(name); v != "" {
			t.Errorf("recorded %s=%q carried into B's replay", name, v)
		}
	}
	// Lane B: recorded values ride only on the carry
	// allowlist, so an unclassified custom header (whose
	// value the recorder never exports) stays behind,
	// while an allowlisted negotiation header carries.
	if got.Get("X-Custom") != "" {
		t.Errorf("unclassified recorded header carried: %q", got.Get("X-Custom"))
	}
	if got.Get("Accept-Language") != "en" {
		t.Errorf("allowlisted recorded header dropped: %q", got.Get("Accept-Language"))
	}

	// The same dot/hyphen collision in B's own material:
	// which value a CGI-style server honours would be
	// map-iteration random, so it is refused up front.
	bad := models.Identity{Label: "bob", AuthHeaders: map[string]string{
		"X-Api-Key": "onevalue", "X.Api.Key": "othervalue",
	}}
	if _, err := e.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"},
		bad); err == nil {
		t.Fatal("dot/hyphen duplicate auth header accepted")
	}
}
