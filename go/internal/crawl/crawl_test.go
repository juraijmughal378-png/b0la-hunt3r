package crawl

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/session"
)

// loginServer answers a POST with a token for the label named in
// the email (alice@ / bob@), so one server can serve both flows.
func loginServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var creds map[string]string
		_ = json.Unmarshal(raw, &creds)
		label := strings.TrimSuffix(strings.SplitN(creds["email"], "@", 2)[0], "@lab.local")
		if creds["password"] != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"bad credentials"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token": "jwt-%s-1"}`, label)
	}))
}

// appServer answers GETs with a body naming the caller: it reads
// the Authorization header and echoes the token's label back.
func appServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		label := strings.TrimPrefix(strings.TrimSuffix(auth, "-1"), "Bearer jwt-")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path": %q, "seen_as": %q}`, r.URL.Path, label)
	}))
}

func testManager(t *testing.T, loginURL string) *session.SessionManager {
	t.Helper()
	m := session.NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	for _, label := range []string{"alice", "bob"} {
		flow := session.LoginFlow{
			Label:         label,
			LoginURL:      loginURL,
			TokenJSONPath: "token",
			HeaderName:    "Authorization",
			BearerPrefix:  true,
		}
		if err := m.Add(flow, session.Credentials{Email: label + "@lab.local", Password: "secret"}); err != nil {
			t.Fatalf("Add %s: %v", label, err)
		}
	}
	if err := m.LoginAll(); err != nil {
		t.Fatalf("LoginAll: %v", err)
	}
	return m
}

func TestRecordVisitsAsEachIdentity(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	urls := []string{app.URL + "/api/things", app.URL + "/api/things/1"}
	recorded, err := c.RecordAll(urls)
	if err != nil {
		t.Fatalf("RecordAll: %v", err)
	}
	if len(recorded) != 2 {
		t.Fatalf("recorded identities = %d, want 2", len(recorded))
	}
	for _, label := range []string{"alice", "bob"} {
		exchanges := recorded[label]
		if len(exchanges) != 2 {
			t.Fatalf("%s exchanges = %d, want 2", label, len(exchanges))
		}
		for _, ex := range exchanges {
			if ex.IdentityLabel != label {
				t.Fatalf("exchange label = %q, want %q", ex.IdentityLabel, label)
			}
			if !strings.Contains(ex.ResponseBody, `"seen_as": "`+label+`"`) {
				t.Fatalf("%s response does not show its own label: %s", label, ex.ResponseBody)
			}
		}
	}
	// The two identities' recordings differ only in the label: the
	// same URLs were visited as each.
	if recorded["alice"][0].URL != recorded["bob"][0].URL {
		t.Fatalf("alice URL %q != bob URL %q", recorded["alice"][0].URL, recorded["bob"][0].URL)
	}
}

func TestRecordUnknownLabel(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	_, err := c.Record("carol", []string{"http://127.0.0.1/"})
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "no live session") {
		t.Fatalf("error = %v, want a no-live-session reason", err)
	}
}

func TestRecordOutOfScopeAborts(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	// The first URL is fine, the second is out of scope: the crawl
	// aborts and returns nothing for this identity.
	_, err := c.Record("alice", []string{app.URL + "/api/things", "http://example.com/api/things"})
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "not in scope") {
		t.Fatalf("error = %v, want a scope refusal", err)
	}
}

func TestRecordNon2xxIsRecorded(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"no such thing"}`))
	}))
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	exchanges, err := c.Record("alice", []string{app.URL + "/api/nope"})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(exchanges) != 1 || exchanges[0].Status != http.StatusNotFound {
		t.Fatalf("exchanges = %+v, want one 404", exchanges)
	}
}
