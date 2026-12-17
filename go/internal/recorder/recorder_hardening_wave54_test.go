package recorder

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A redirect to a different origin (port included) must
// not forward this identity's auth material; Go strips
// only its own sensitive list and only across domains, so
// Authorization/Cookie across ports and any custom API
// key would otherwise leak to the bounce target.
func TestWave54RedirectCrossOriginStripsAuth(t *testing.T) {
	var dstKey, dstAuth, dstCookie, dstAccept string
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dstKey = r.Header.Get("X-Api-Key")
		dstAuth = r.Header.Get("Authorization")
		dstCookie = r.Header.Get("Cookie")
		dstAccept = r.Header.Get("Accept")
		fmt.Fprint(w, "dst")
	}))
	defer dst.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/same" {
			http.Redirect(w, r, "/landing", http.StatusFound)
			return
		}
		if r.URL.Path == "/landing" {
			fmt.Fprint(w, r.Header.Get("X-Api-Key"))
			return
		}
		http.Redirect(w, r, dst.URL+"/landing", http.StatusFound)
	}))
	defer src.Close()
	rec := NewRecorder(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer SECRET", "X-Api-Key": "KEYSECRET"},
		Cookies:     map[string]string{"session": "COOKIESECRET"},
	}, nil)
	if _, err := rec.Request("GET", src.URL+"/start", map[string]string{"Accept": "application/json"}, ""); err != nil {
		t.Fatal(err)
	}
	if dstKey != "" || dstAuth != "" || dstCookie != "" {
		t.Fatalf("auth forwarded cross-origin: key=%q auth=%q cookie=%q", dstKey, dstAuth, dstCookie)
	}
	if dstAccept != "application/json" {
		t.Fatalf("safe header dropped cross-origin: %q", dstAccept)
	}
	ex, err := rec.Request("GET", src.URL+"/same", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if ex.ResponseBody != "KEYSECRET" {
		t.Fatalf("same-origin redirect lost auth: body %q", ex.ResponseBody)
	}
}

func TestWave54MethodLabelFragmentNormalised(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Method)
	}))
	defer srv.Close()
	rec := NewRecorder(models.Identity{Label: " alice\nFAKE"}, nil)
	ex, err := rec.Request(" get ", srv.URL+"/x#FRAGSECRET", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if ex.Method != "GET" || ex.IdentityLabel != "alice" {
		t.Fatalf("method/label not normalised: %+v", ex)
	}
	if strings.Contains(ex.URL, "FRAGSECRET") || strings.Contains(ex.URL, "#") {
		t.Fatalf("fragment recorded: %q", ex.URL)
	}
	// Embedded credentials are refused by scope before
	// any traffic (pin).
	userinfo := strings.Replace(srv.URL, "http://", "http://user:PASSSECRET@", 1) + "/x"
	if _, err := rec.Request("GET", userinfo, nil, ""); err == nil {
		t.Fatal("userinfo URL accepted")
	}
	if len(rec.Exchanges()) != 1 {
		t.Fatalf("refused request recorded: %d exchanges", len(rec.Exchanges()))
	}
}

func TestWave54DumpModeOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "exp.json")
	ex := []models.Exchange{{IdentityLabel: "alice", Method: "GET", URL: "http://127.0.0.1/x", Status: 200, ResponseBody: "private"}}
	if err := DumpExchanges(ex, p); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(p); info.Mode().Perm() != 0o600 {
		t.Fatalf("dump mode %04o, want 0600", info.Mode().Perm())
	}
	// A pre-existing world-readable file must not keep
	// its mode through truncation.
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := DumpExchanges(ex, p); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(p); info.Mode().Perm() != 0o600 {
		t.Fatalf("re-dump mode %04o, want 0600", info.Mode().Perm())
	}
}

func TestWave54HarStatusAndPadding(t *testing.T) {
	har := filepath.Join(t.TempDir(), "x.har")
	content := `{"log":{"entries":[
	 {"request":{"method":"GET","url":"http://127.0.0.1/a"},"response":{"status":0}},
	 {"request":{"method":"GET","url":"http://127.0.0.1/b"},"response":{"status":999}},
	 {"request":{"method":"GET","url":"http://127.0.0.1/c"},"response":{"status":-1}},
	 {"request":{"method":" get ","url":" http://127.0.0.1/d#FRAG "},"response":{"status":200}}
	]}}`
	if err := os.WriteFile(har, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	exs, err := LoadHar(har, " alice\nFAKE")
	if err != nil {
		t.Fatal(err)
	}
	if len(exs) != 1 {
		t.Fatalf("entries = %+v, want only the 200", exs)
	}
	if exs[0].Method != "GET" || exs[0].URL != "http://127.0.0.1/d" || exs[0].IdentityLabel != "alice" {
		t.Fatalf("entry not normalised: %+v", exs[0])
	}
}

func TestWave54SanitizeControlValueAndLoadCap(t *testing.T) {
	out := SanitizeHeaders([]models.HeaderRecord{
		{Name: "Cache-Control", Present: true, Value: "no-store\x1b[31mEVIL\x7f"},
		{Name: "Vary", Present: true, Value: "Accept-Encoding"},
	})
	for _, h := range out {
		if h.Name == "cache-control" && h.Value != "" {
			t.Fatalf("control-bearing value stored: %q", h.Value)
		}
		if h.Name == "vary" && h.Value != "Accept-Encoding" {
			t.Fatalf("clean value dropped: %+v", h)
		}
	}
	old := maxRecordingFileBytes
	maxRecordingFileBytes = 16
	defer func() { maxRecordingFileBytes = old }()
	p := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(p, []byte(strings.Repeat(" ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadExchanges(p); err == nil {
		t.Fatal("oversized recording loaded")
	}
	if _, err := LoadHar(p, "alice"); err == nil {
		t.Fatal("oversized HAR loaded")
	}
}
