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

// Wave 9A: credential parameters in the trace URL spelled
// with an encoded separator (token%3d…), a double-encoded
// name (tok%2565n=…), a matrix encoded separator, or as a
// bare path segment (token=… / x&token=…) leaked verbatim:
// url.Parse puts the whole "token=SECRET" in the query key,
// where redacting the value leaves the secret in the name.
func TestWave9ATraceURLCredentialSpellings(t *testing.T) {
	for _, raw := range []string{
		"https://lab.example/x?token%3dSECRETVALUE1",
		"https://lab.example/x?tok%2565n=SECRETVALUE2",
		"https://lab.example/x;token%3dSECRETVALUE3",
		"https://lab.example/token=SECRETVALUE4/x",
		"https://lab.example/x&token=SECRETVALUE5",
		"https://lab.example/x?token[]=SECRETVALUE6",
		"https://lab.example/x?next=/y%3Ftoken%3DSECRETVALUE7",
	} {
		got := scrubTraceURL(raw)
		if strings.Contains(got, "SECRETVALUE") {
			t.Errorf("scrubTraceURL(%q) = %q, secret recoverable", raw, got)
		}
	}
	for _, raw := range []string{
		"https://lab.example/users/123?page=2&q=hello",
		"https://lab.example/x?next=/y",
	} {
		got := scrubTraceURL(raw)
		if !strings.Contains(got, "/users/123") && !strings.Contains(got, "next=") {
			t.Errorf("scrubTraceURL(%q) = %q, benign reference lost", raw, got)
		}
	}
}

// Wave 9A: colon-shaped and attribute-shaped credential
// text in a trace body or an ordinary header value
// ("password: …", <x api_key="…"/>) carried no '=' pair the
// scrubbers recognised, so it travelled into logs verbatim.
func TestWave9ATraceColonAndAttrSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Custom", "token: HEADERSECRET1")
		w.Header().Set("X-Other", `api_key="HEADERSECRET2"`)
		fmt.Fprint(w, "password: BODYSECRET1\ntoken: BODYSECRET2 "+
			`<x api_key="BODYSECRET3"/> <y session='BODYSECRET4'/>`+
			" the token: expired notice stays readable-ish")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	res, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	for _, secret := range []string{
		"HEADERSECRET1", "HEADERSECRET2", "BODYSECRET1",
		"BODYSECRET2", "BODYSECRET3", "BODYSECRET4",
	} {
		if strings.Contains(trace, secret) {
			t.Errorf("trace leaks %q: %s", secret, trace)
		}
	}
}

// Wave 9A: replaying alice's recording as a homoglyph twin
// ("аlice" with a Cyrillic а, or fullwidth) is replaying as
// alice: it proves nothing and must be refused before any
// traffic, exactly like the exact spelling.
func TestWave9AHomoglyphSameIdentityRefused(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	for _, twin := range []string{"\u0430lice", "ａｌｉｃｅ", "ALICE"} {
		_, err := e.Replay(context.Background(), rec, models.Identity{Label: twin})
		if !errors.Is(err, ErrSameIdentity) {
			t.Errorf("Replay as %q err = %v, want ErrSameIdentity", twin, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("server hit %d times, want refusal before traffic", hits.Load())
	}
}

// Wave 9A: identity material the transport silently alters
// (a cookie value it re-quotes for space/comma, an auth
// header value with edge padding it trims) would send a
// different credential than the operator configured; refuse
// it before traffic like other unsafe material. Ordinary
// values (Bearer …, base64 cookie padding) stay sendable.
func TestWave9AIdentityMaterialAlteredOnWireRefused(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/x"}
	bad := []models.Identity{
		{Label: "bob", Cookies: map[string]string{"session": "a b"}},
		{Label: "bob", Cookies: map[string]string{"session": "a,b"}},
		{Label: "bob", AuthHeaders: map[string]string{"Authorization": " Bearer abc"}},
		{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer abc "}},
	}
	for _, id := range bad {
		if _, err := e.Replay(context.Background(), rec, id); err == nil {
			t.Errorf("Replay with identity %+v accepted, want refusal", id)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("server hit %d times, want refusal before traffic", hits.Load())
	}
	good := models.Identity{
		Label:       "bob",
		AuthHeaders: map[string]string{"Authorization": "Bearer abc.def"},
		Cookies:     map[string]string{"session": "abc123=="},
	}
	if _, err := e.Replay(context.Background(), rec, good); err != nil {
		t.Errorf("Replay with ordinary identity refused: %v", err)
	}
	if hits.Load() != 1 {
		t.Errorf("server hit %d times, want 1", hits.Load())
	}
}

// Wave 9A: a _method tunnel in a path matrix parameter
// (/x;_method=DELETE) or with a bracketed name
// (_method[verb]=DELETE) is the same write tunnel as the
// query spelling and must be gated without the opt-in.
func TestWave9AMethodTunnelMatrixAndBracket(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	for _, path := range []string{
		"/x;_method=DELETE",
		"/x?_method[verb]=DELETE",
		"/x;_method=delete",
	} {
		rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + path}
		_, err := e.Replay(context.Background(), rec, models.Identity{Label: "bob"})
		if !errors.Is(err, ErrMethodNotAllowed) {
			t.Errorf("Replay %s err = %v, want ErrMethodNotAllowed", path, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("server hit %d times, want refusal before traffic", hits.Load())
	}
}

// Wave 9A: a stale cache buster separated by ';' (matrix or
// query) must be replaced like the '&' spelling, or a
// semicolon-parsing server/cache keys on the stale value
// and ReplayFresh is not fresh.
func TestWave9AReplayFreshSemicolonBusterReplaced(t *testing.T) {
	var gotURI atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURI.Store(r.RequestURI)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	for _, path := range []string{
		"/x;b0la_cache_buster=stalevalue",
		"/x?a=1;b0la_cache_buster=stalevalue",
	} {
		rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + path}
		if _, err := e.ReplayFresh(context.Background(), rec, models.Identity{Label: "bob"}); err != nil {
			t.Fatal(err)
		}
		uri, _ := gotURI.Load().(string)
		if strings.Contains(uri, "stalevalue") {
			t.Errorf("ReplayFresh %s sent %q, stale buster survived", path, uri)
		}
		if !strings.Contains(uri, "b0la_cache_buster=") {
			t.Errorf("ReplayFresh %s sent %q, no buster", path, uri)
		}
	}
}
