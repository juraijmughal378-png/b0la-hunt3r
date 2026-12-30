package replay

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane V: identity-assertion headers used by real auth proxies
// (Authelia Remote-Name, GCP IAP, Cloudflare Access, Azure
// EasyAuth, oauth2-proxy) must not carry the owner's recorded
// values into B's replay, nor show in the trace.
func TestLaneVProxyIdentityHeadersNotCarried(t *testing.T) {
	names := []string{
		"Remote-Name", "X-Remote-Name",
		"X-Goog-Authenticated-User-Email", "X-Goog-Authenticated-User-Id",
		"Cf-Access-Authenticated-User-Email",
		"X-Ms-Client-Principal", "X-Ms-Client-Principal-Id",
		"X-Ms-Client-Principal-Name",
		"X-Authenticated-User-Id", "X-Authenticated-User-Email",
		"X-Auth-Request-Preferred-Username",
		"X-Access", "Dpop",
	}
	var mu sync.Mutex
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		for _, n := range names {
			got[n] = r.Header.Get(n)
		}
		mu.Unlock()
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	var recHeaders []models.HeaderRecord
	for _, n := range names {
		recHeaders = append(recHeaders, models.HeaderRecord{Name: n, Present: true, Value: "alice-owner-value"})
	}
	res, err := fastEngine().Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x",
		RequestHeaders: recHeaders,
	}, bob)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, n := range names {
		if got[n] != "" {
			t.Errorf("owner header %s carried into replay: %q", n, got[n])
		}
	}
	for name, v := range res.Trace.RequestHeaders {
		if strings.Contains(v, "alice-owner-value") {
			t.Errorf("trace request header %s leaks owner value %q", name, v)
		}
	}
}

// Lane V: trace bodies/URLs must redact credential fields whose
// names the earlier waves did not list (private_key, access_key,
// pwd, sid, csrf, bearer/refresh/access fields, unicode-escaped
// JSON keys).
func TestLaneVTraceSecretFieldSpellings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Access", "RESPACCESSSECRET")
		fmt.Fprint(w, `{"private_key":"RESPPRIVSECRET","access_key":"RESPAKSECRET","pwd":"RESPPWDSECRET","sid":"RESPSIDSECRET","_csrf":"RESPCSRFSECRET","bearer":"RESPBEARERSECRET","refresh":"RESPREFRESHSECRET","access":"RESPACCESSFIELD","pass\u0077ord":"RESPUNICODESECRET","req_pwd":"REQPWDSECRET","req_sid":"REQSIDSECRET","req_csrf":"REQCSRFSECRET","req_private_key":"REQPRIVSECRET","note":"ok"}`)
	}))
	defer srv.Close()
	res, err := fastEngine().Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/x?view=full",
		// Credential form fields in the recorded body are
		// refused before traffic since lane E 2026-12-30,
		// and bare refresh/access URL carriers since lane
		// CC 2026-12-30, so the REQ secrets ride the
		// response body.
		RequestBody: "note=hello",
	}, bob)
	if err != nil {
		t.Fatal(err)
	}
	blob := res.Trace.URL + "|" + res.Trace.RequestBody + "|" + res.Trace.ResponseBody
	for _, v := range res.Trace.ResponseHeaders {
		blob += "|" + v
	}
	for _, secret := range []string{
		"RESPACCESSSECRET", "RESPPRIVSECRET", "RESPAKSECRET", "RESPPWDSECRET",
		"RESPSIDSECRET", "RESPCSRFSECRET", "RESPBEARERSECRET", "RESPREFRESHSECRET",
		"RESPACCESSFIELD", "RESPUNICODESECRET",
		"REQPWDSECRET", "REQSIDSECRET", "REQCSRFSECRET", "REQPRIVSECRET",
	} {
		if strings.Contains(blob, secret) {
			t.Errorf("trace leaks %s: %s", secret, blob)
		}
	}
	if !strings.Contains(res.Trace.URL, "view=full") {
		t.Errorf("benign query lost: %q", res.Trace.URL)
	}
}

// Lane V: ReplayFresh must defeat a stale buster in flag, array
// and upper-case spellings too — a first-value server would
// otherwise keep serving the cached representation.
func TestLaneVReplayFreshStaleBusterSpellings(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	for _, suffix := range []string{
		"/x?b0la_cache_buster&page=2",
		"/x?b0la_cache_buster[]=stale&page=2",
		"/x?B0LA_CACHE_BUSTER=stale&page=2",
	} {
		if _, err := fastEngine().ReplayFresh(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + suffix,
		}, bob); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(queries) != 3 {
		t.Fatalf("queries = %v", queries)
	}
	for _, q := range queries {
		if strings.Contains(q, "stale") {
			t.Errorf("stale buster survived: %q", q)
		}
		// Exactly one buster parameter, with a value, first or
		// only spelling the server can pick.
		if strings.Count(strings.ToLower(q), "b0la_cache_buster") != 1 {
			t.Errorf("query %q does not carry exactly one buster", q)
		}
		if !strings.Contains(q, "b0la_cache_buster=") || strings.HasSuffix(q, "b0la_cache_buster=") {
			t.Errorf("query %q buster has no value", q)
		}
	}
}

// Lane V: identity material that cannot go on the wire as
// configured (framing/hop-by-hop header names Go silently
// drops or rewrites) and ambiguous cookie material (a Cookie
// auth header plus a Cookies map naming the same cookie) must
// be refused before traffic, like other mangled material.
func TestLaneVIdentityMaterialWireHonesty(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	bad := []models.Identity{
		{Label: "bob", AuthHeaders: map[string]string{"Host": "evil.example"}},
		{Label: "bob", AuthHeaders: map[string]string{"Content-Length": "999"}},
		{Label: "bob", AuthHeaders: map[string]string{"Transfer-Encoding": "chunked"}},
		{Label: "bob", AuthHeaders: map[string]string{"Connection": "close"}},
		{Label: "bob",
			AuthHeaders: map[string]string{"Cookie": "session=header-value"},
			Cookies:     map[string]string{"session": "map-value"}},
	}
	for i, id := range bad {
		if _, err := fastEngine().Replay(context.Background(), rec, id); err == nil {
			t.Errorf("bad identity %d accepted: %+v", i, id)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Fatalf("refused identities sent %d requests", hits)
	}
}

// Lane V pin: a Cookie auth header and a Cookies map with
// disjoint names combine — both of B's cookies go on the wire.
func TestLaneVDisjointCookieMaterialCombines(t *testing.T) {
	var got string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = r.Header.Get("Cookie")
		mu.Unlock()
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	_, err := fastEngine().Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x",
	}, models.Identity{Label: "bob",
		AuthHeaders: map[string]string{"Cookie": "other=header-value"},
		Cookies:     map[string]string{"session": "map-value"}})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(got, "other=header-value") || !strings.Contains(got, "session=map-value") {
		t.Fatalf("cookie header = %q, want both B cookies", got)
	}
}
