package crawl

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Lane L 2026-12-31: the seed gate refuses credential-carrier
// seeds because the URL credential, not the identity session,
// would decide whose data returns. A server-chosen redirect
// hop to the same carrier was followed anyway.
func TestLaneL20261231RedirectToCredentialCarrierNotFollowed(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	target := newCountingServer(t, nil)
	app := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bounce-key":
			http.Redirect(w, r, target.server.URL+"/notes?api_key=other-material", http.StatusFound)
		case "/bounce-magic":
			http.Redirect(w, r, target.server.URL+"/magic/other-material-value", http.StatusFound)
		case "/bounce-ok":
			http.Redirect(w, r, target.server.URL+"/notes", http.StatusFound)
		default:
			fmt.Fprint(w, "ok")
		}
	})
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	for _, seed := range []string{"/bounce-key", "/bounce-magic"} {
		before := target.hits.Load()
		exchanges, err := c.Record("alice", []string{app.server.URL + seed})
		if err != nil {
			t.Fatalf("%s: %v", seed, err)
		}
		if len(exchanges) != 1 || exchanges[0].Status != http.StatusFound {
			t.Errorf("%s: exchanges = %+v, want unfollowed 302", seed, exchanges)
		}
		if got := target.hits.Load() - before; got != 0 {
			t.Errorf("%s: credential-carrier hop received %d requests", seed, got)
		}
	}
	// Positive control: an ordinary in-scope redirect is followed.
	exchanges, err := c.Record("alice", []string{app.server.URL + "/bounce-ok"})
	if err != nil {
		t.Fatal(err)
	}
	if len(exchanges) != 1 || exchanges[0].Status != http.StatusOK {
		t.Errorf("ordinary redirect exchanges = %+v, want followed 200", exchanges)
	}
	if target.pathHits("/notes") != 1 {
		t.Errorf("ordinary redirect target hits = %d, want 1", target.pathHits("/notes"))
	}
}

// Lane L wave 2: impersonation GET routes are writes a plain
// crawl must not execute, as seed or redirect hop.
func TestLaneL20261231ImpersonationRoutesRefused(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bounce" {
			http.Redirect(w, r, "/impersonate/7", http.StatusFound)
			return
		}
		fmt.Fprint(w, "ok")
	})
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	for _, seed := range []string{"/impersonate/7", "/switch-user/7", "/act-as/7"} {
		if _, err := c.Record("alice", []string{app.server.URL + seed}); err == nil {
			t.Errorf("seed %s visited", seed)
		}
		if app.pathHits(seed) != 0 {
			t.Errorf("seed %s received traffic", seed)
		}
	}
	exchanges, err := c.Record("alice", []string{app.server.URL + "/bounce"})
	if err != nil {
		t.Fatal(err)
	}
	if len(exchanges) != 1 || exchanges[0].Status != http.StatusFound {
		t.Errorf("impersonation hop exchanges = %+v, want unfollowed 302", exchanges)
	}
	if app.pathHits("/impersonate/7") != 0 {
		t.Error("impersonation redirect hop received traffic")
	}
	// Positive control: ordinary account page still crawls.
	if _, err := c.Record("alice", []string{app.server.URL + "/account"}); err != nil {
		t.Fatal(err)
	}
}

// Lane L wave 3: impersonation named by a dispatch
// parameter is the same write as the path spelling.
func TestLaneL20261231ImpersonationDispatchParamRefused(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	for _, seed := range []string{"/?action=impersonate", "/?op=switch-user", "/?cmd=act-as"} {
		if _, err := c.Record("alice", []string{app.server.URL + seed}); err == nil {
			t.Errorf("seed %s visited", seed)
		}
	}
	if app.hits.Load() != 0 {
		t.Errorf("impersonation dispatch seeds received %d requests", app.hits.Load())
	}
	if _, err := c.Record("alice", []string{app.server.URL + "/?action=view"}); err != nil {
		t.Fatal(err)
	}
}

// Lane L wave 4: a seed carrying a one-time purpose
// credential parameter is visited as every identity,
// consuming/claiming it under the first label.
func TestLaneL20261231PurposeCredentialSeedRefused(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	for _, seed := range []string{
		"/cb?reset=one-time-value", "/cb?magic=one-time-value",
		"/cb?invite=one-time-value", "/cb?share=one-time-value",
	} {
		if _, err := c.Record("alice", []string{app.server.URL + seed}); err == nil {
			t.Errorf("seed %s visited", seed)
		}
	}
	if app.hits.Load() != 0 {
		t.Errorf("purpose-credential seeds received %d requests", app.hits.Load())
	}
	if _, err := c.Record("alice", []string{app.server.URL + "/cb?page=2"}); err != nil {
		t.Fatal(err)
	}
}

// Lane L wave 5: bracket-nested credential parameters in
// a seed are the same carrier as the flat spelling.
func TestLaneL20261231BracketCredentialSeedRefused(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	for _, seed := range []string{
		"/cb?user[api_key]=other-material",
		"/cb?auth[token]=other-material",
	} {
		if _, err := c.Record("alice", []string{app.server.URL + seed}); err == nil {
			t.Errorf("seed %s visited", seed)
		}
	}
	if app.hits.Load() != 0 {
		t.Errorf("bracket credential seeds received %d requests", app.hits.Load())
	}
	if _, err := c.Record("alice", []string{app.server.URL + "/cb?user[name]=alice"}); err != nil {
		t.Fatal(err)
	}
}

// Lane L wave 6: double-encoded bracket credential seed.
func TestLaneL20261231DoubleEncodedBracketSeedRefused(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	seed := "/cb?user%255Bapi_key%255D=other-material"
	if _, err := c.Record("alice", []string{app.server.URL + seed}); err == nil {
		t.Error("double-encoded bracket credential seed visited")
	}
	if app.hits.Load() != 0 {
		t.Errorf("seed received %d requests", app.hits.Load())
	}
}

// Lane L wave 7: bracket dispatch spelling in a seed.
func TestLaneL20261231BracketDispatchSeedRefused(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	if _, err := c.Record("alice", []string{app.server.URL + "/?action[]=switch-user"}); err == nil {
		t.Error("bracket dispatch seed visited")
	}
	if app.hits.Load() != 0 {
		t.Errorf("seed received %d requests", app.hits.Load())
	}
}

// Lane L wave 10: camelCase impersonation routes.
func TestLaneL20261231CamelImpersonationRoutesRefused(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	for _, seed := range []string{"/switchUser/7", "/actAs/7", "/loginAs/7"} {
		if _, err := c.Record("alice", []string{app.server.URL + seed}); err == nil {
			t.Errorf("seed %s visited", seed)
		}
	}
	if app.hits.Load() != 0 {
		t.Errorf("camel impersonation seeds received %d requests", app.hits.Load())
	}
}

// Lane L wave 17: name/value split credential seed.
func TestLaneL20261231NameValueSeedRefused(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	if _, err := c.Record("alice", []string{app.server.URL + "/cb?name=api_key&value=other-material"}); err == nil {
		t.Error("name/value credential seed visited")
	}
	if app.hits.Load() != 0 {
		t.Errorf("seed received %d requests", app.hits.Load())
	}
}

// Lane L wave 26: parallel crawl credential redirect guard.
func TestLaneL20261231ParallelCredentialRedirectNotFollowed(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	target := newCountingServer(t, nil)
	app := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.server.URL+"/notes?api_key=other-material", http.StatusFound)
	})
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	exchanges, err := c.RecordParallel("alice",
		[]string{app.server.URL + "/a", app.server.URL + "/b"}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(exchanges) != 2 {
		t.Fatalf("exchanges = %+v", exchanges)
	}
	for _, ex := range exchanges {
		if ex.Status != http.StatusFound {
			t.Errorf("status = %d, want unfollowed 302", ex.Status)
		}
	}
	if target.hits.Load() != 0 {
		t.Errorf("credential hop received %d requests", target.hits.Load())
	}
}

// Lane L wave 28: matrix-parameter purpose credential seed.
func TestLaneL20261231MatrixPurposeSeedRefused(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	if _, err := c.Record("alice", []string{app.server.URL + "/cb;magic=one-time-value"}); err == nil {
		t.Error("matrix purpose credential seed visited")
	}
	if app.hits.Load() != 0 {
		t.Errorf("seed received %d requests", app.hits.Load())
	}
}

// Lane L wave 29: encoded name/value credential seed.
func TestLaneL20261231EncodedNameValueSeedRefused(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	if _, err := c.Record("alice", []string{app.server.URL + "/cb?name=api%5Fkey&value=other-material"}); err == nil {
		t.Error("encoded name/value credential seed visited")
	}
	if app.hits.Load() != 0 {
		t.Errorf("seed received %d requests", app.hits.Load())
	}
}
