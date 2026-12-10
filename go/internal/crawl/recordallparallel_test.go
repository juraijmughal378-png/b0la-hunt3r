package crawl

import (
	"strconv"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

func TestRecordAllParallelBothIdentitiesSeedOrder(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	urls := []string{}
	for i := 0; i < 6; i++ {
		urls = append(urls, app.URL+"/api/things/"+strconv.Itoa(i))
	}
	recorded, err := c.RecordAllParallel(urls, 3)
	if err != nil {
		t.Fatalf("RecordAllParallel: %v", err)
	}
	if len(recorded) != 2 {
		t.Fatalf("identities = %d, want 2", len(recorded))
	}
	for _, label := range []string{"alice", "bob"} {
		exchanges := recorded[label]
		if len(exchanges) != len(urls) {
			t.Fatalf("%s exchanges = %d, want %d", label, len(exchanges), len(urls))
		}
		for i, ex := range exchanges {
			if ex.URL != urls[i] || ex.IdentityLabel != label {
				t.Fatalf("%s exchange %d = %q/%q, want %q/%q", label, i, ex.URL, ex.IdentityLabel, urls[i], label)
			}
			if !strings.Contains(ex.ResponseBody, `"seen_as": "`+label+`"`) {
				t.Fatalf("%s exchange %d seen as someone else: %s", label, i, ex.ResponseBody)
			}
		}
	}
}

func TestRecordAllParallelOneWorkerMatchesRecordAll(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	urls := []string{app.URL + "/api/a", app.URL + "/api/b"}
	par, err := c.RecordAllParallel(urls, 1)
	if err != nil {
		t.Fatalf("RecordAllParallel(1): %v", err)
	}
	if len(par) != 2 || len(par["alice"]) != 2 || len(par["bob"]) != 2 {
		t.Fatalf("recorded = %v, want 2 exchanges per identity", par)
	}
}

func TestRecordAllParallelOutOfScopeErrors(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	urls := []string{app.URL + "/api/a", "http://example.com/api/b"}
	_, err := c.RecordAllParallel(urls, 2)
	if err == nil {
		t.Fatal("expected out-of-scope error, got nil")
	}
	if !strings.Contains(err.Error(), "not in scope") {
		t.Fatalf("error = %v, want scope refusal", err)
	}
}
