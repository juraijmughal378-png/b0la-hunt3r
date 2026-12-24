package recorder

// Adversarial review, 2026-12-23 (lane L): recorder/scope/
// session safety. Bugs pinned here: a recorder held the
// caller's scope map, cookie jar and transport by reference
// (post-construction mutation widened scope, a shared jar
// carried one identity's cookies into another's requests,
// transport rewiring rerouted traffic), case-duplicate auth
// headers resolved nondeterministically, and exports leaked
// credential-shaped body fields and URL query parameters
// while a hand-built label bypassed normalisation.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Mutating the caller's allowlist after construction must
// neither widen a live recorder nor race its checks: the
// recorder snapshots its scope (the crawl/replay precedent).
func TestHardening20261223ScopeSnapshot(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	caller := scope.NewScope() // empty: refuse everything
	rec := NewRecorder(models.Identity{Label: "alice"}, caller)
	caller.AllowedHosts["127.0.0.1"] = true // widen after construction
	if _, err := rec.Request("GET", srv.URL+"/x", nil, ""); err == nil {
		t.Fatal("post-construction scope mutation widened the recorder")
	}
	if hits != 0 {
		t.Errorf("refused target contacted %d times", hits)
	}
	// The snapshot still serves hosts allowlisted at build time.
	rec2 := NewRecorder(models.Identity{Label: "alice"}, scope.DefaultScope())
	if _, err := rec2.Request("GET", srv.URL+"/x", nil, ""); err != nil {
		t.Errorf("allowlisted request failed: %v", err)
	}
}

// A caller-supplied cookie jar is shared state: cookies a
// server sets for alice must never ride bob's requests
// through the same client. The recorder nils the jar
// (session.Login precedent); identity cookies are explicit.
func TestHardening20261223SharedJarDoesNotCarryCookies(t *testing.T) {
	var echoCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/set" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "ALICEJARSECRET", Path: "/"})
		}
		echoCookie = r.Header.Get("Cookie")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	alice := NewRecorderWithClient(models.Identity{Label: "alice"}, nil, client)
	if _, err := alice.Request("GET", srv.URL+"/set", nil, ""); err != nil {
		t.Fatal(err)
	}
	bob := NewRecorderWithClient(models.Identity{Label: "bob"}, nil, client)
	if _, err := bob.Request("GET", srv.URL+"/echo", nil, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(echoCookie, "ALICEJARSECRET") {
		t.Errorf("alice's jar cookie rode bob's request: %q", echoCookie)
	}
	if client.Jar == nil {
		t.Error("caller's client was mutated (jar nilled in place)")
	}
}

// Mutating the caller's transport after construction must
// not reroute a live recorder; an unbounded client timeout
// is capped like session/crawl.
func TestHardening20261223TransportSnapshotAndTimeoutCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	transport := &http.Transport{Proxy: nil}
	rec := NewRecorderWithClient(models.Identity{Label: "alice"}, nil,
		&http.Client{Transport: transport})
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("rerouted")
	}
	if _, err := rec.Request("GET", srv.URL+"/x", nil, ""); err != nil {
		t.Errorf("post-construction transport mutation rerouted recorder: %v", err)
	}
	if rec.client.Timeout <= 0 || rec.client.Timeout > 2*time.Minute {
		t.Errorf("unbounded timeout not capped: %v", rec.client.Timeout)
	}
	slow := NewRecorderWithClient(models.Identity{Label: "alice"}, nil,
		&http.Client{Timeout: time.Hour})
	if slow.client.Timeout > 2*time.Minute {
		t.Errorf("hour timeout not capped: %v", slow.client.Timeout)
	}
}

// Case-duplicate auth header names in one identity map must
// resolve deterministically (sorted-key application), never
// by Go map iteration order: the wire credential for a
// labelled identity must not flip between runs.
func TestHardening20261223CaseDuplicateHeadersDeterministic(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	for i := 0; i < 25; i++ {
		rec := NewRecorder(models.Identity{
			Label: "alice",
			AuthHeaders: map[string]string{
				"Authorization": "Bearer FIRSTVALUE",
				"authorization": "Bearer SECONDVALUE",
			},
		}, nil)
		if _, err := rec.Request("GET", srv.URL+"/x", nil, ""); err != nil {
			t.Fatal(err)
		}
		if got != "Bearer SECONDVALUE" {
			t.Fatalf("run %d: Authorization = %q, want deterministic sorted-key winner", i, got)
		}
	}
}

// Credential-shaped body fields must not reach an export:
// JSON (nested, escaped keys, camelCase), form-encoded and
// Bearer text are redacted, while canary markers and
// ordinary fields — the ownership evidence — survive.
func TestHardening20261223ExportRedactsCredentialBodyFields(t *testing.T) {
	const marker = "CANARY-b0la-7f3a9c-alice-private-note"
	exchanges := []models.Exchange{
		{IdentityLabel: "alice", Method: "POST", URL: "http://127.0.0.1/login", Status: 200,
			RequestBody:  `{"email":"alice@lab.local","password":"JSONPASSSECRET"}`,
			ResponseBody: `{"authentication":{"token":"JSONTOKENSECRET"},"note":"` + marker + `"}`},
		{IdentityLabel: "alice", Method: "POST", URL: "http://127.0.0.1/x", Status: 200,
			RequestBody:  `{"pass\u0077ord":"ESCAPEDKEYSECRET","accessToken":"CAMELSECRET","author":"alice"}`,
			ResponseBody: "password=FORMSECRET&view=full&api_key=FORMKEYSECRET"},
		{IdentityLabel: "bob", Method: "GET", URL: "http://127.0.0.1/y", Status: 200,
			ResponseBody: "echo Authorization: Bearer BEARERSECRETVALUE done"},
	}
	out := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges(exchanges, out); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"JSONPASSSECRET", "JSONTOKENSECRET", "ESCAPEDKEYSECRET",
		"CAMELSECRET", "FORMSECRET", "FORMKEYSECRET", "BEARERSECRETVALUE",
	} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("export leaked %q:\n%s", secret, raw)
		}
	}
	for _, keep := range []string{marker, "alice@lab.local", "view=full", `author`, `alice`} {
		if !strings.Contains(string(raw), keep) {
			t.Errorf("export lost evidence %q:\n%s", keep, raw)
		}
	}
	// The redacted export still loads back.
	if _, err := LoadExchanges(out); err != nil {
		t.Errorf("redacted export does not load: %v", err)
	}
}

// Credential-named URL parameters (query, encoded names,
// matrix params) are redacted at recording/export; ordinary
// parameters stay as evidence.
func TestHardening20261223CredentialURLParamsRedacted(t *testing.T) {
	hand := []models.Exchange{{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "http://127.0.0.1/reset;jsessionid=MATRIXSECRET/x?id=42&access_token=QUERYSECRET&view=full&access%5Ftoken=ENCODEDSECRET&sig=SIGSECRET"}}
	out := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges(hand, out); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"MATRIXSECRET", "QUERYSECRET", "ENCODEDSECRET", "SIGSECRET"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("export leaked URL secret %q:\n%s", secret, raw)
		}
	}
	for _, keep := range []string{"id=42", "view=full", "/reset", "/x"} {
		if !strings.Contains(string(raw), keep) {
			t.Errorf("export lost URL evidence %q:\n%s", keep, raw)
		}
	}
}

// A hand-built exchange's label gets the same normalisation
// at export as at record/load: no newline injection, no
// second field smuggled into the recording.
func TestHardening20261223ExportNormalizesHandBuiltLabel(t *testing.T) {
	hand := []models.Exchange{{IdentityLabel: " alice\nFAKE", Method: "GET",
		URL: "http://127.0.0.1/x", Status: 200}}
	out := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges(hand, out); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadExchanges(out)
	if err != nil {
		t.Fatal(err)
	}
	if loaded[0].IdentityLabel != "alice" {
		t.Errorf("exported label = %q, want normalised alice", loaded[0].IdentityLabel)
	}
}

// Redirect auth stripping is fail-closed on spelling
// variants of one origin: an explicit default port or a
// trailing-dot host is a different Host string, so auth is
// stripped even when scope allowlists both spellings.
func TestHardening20261223RedirectDefaultPortAndDotStripAuth(t *testing.T) {
	rec := NewRecorder(models.Identity{Label: "alice"},
		scope.NewScope("127.0.0.1", "lab.internal", "lab.internal."))
	mk := func(rawurl string) *http.Request {
		req, err := http.NewRequest("GET", rawurl, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer TOKENSECRET")
		req.Header.Set("Accept", "application/json")
		return req
	}
	for _, tc := range []struct{ first, next string }{
		{"https://127.0.0.1/a", "https://127.0.0.1:443/b"},
		{"http://127.0.0.1:80/a", "http://127.0.0.1/b"},
		{"http://lab.internal/a", "http://lab.internal./b"},
	} {
		req := mk(tc.next)
		if err := rec.client.CheckRedirect(req, []*http.Request{mk(tc.first)}); err != nil {
			t.Errorf("%s -> %s: %v", tc.first, tc.next, err)
			continue
		}
		if req.Header.Get("Authorization") != "" {
			t.Errorf("%s -> %s: auth kept across spelling variant", tc.first, tc.next)
		}
	}
}

// Review-wave regression (2026-12-23): credential-param
// redaction belongs at recording/export, not at exchange
// load. Load is the analysis input — redacting there made
// apikeyleak's key_in_url_served verdict unreachable via
// the CLI (TestAPIKeyLeakCommand). Fragment/userinfo stay
// scrubbed on load, and a re-export redacts the value, so
// it never reaches a new file. Fake value built at runtime.
func TestHardening20261223LoadPreservesCredentialParamForAnalysis(t *testing.T) {
	value := strings.Repeat("Q7", 18)
	dir := t.TempDir()
	foreign := filepath.Join(dir, "foreign.json")
	raw := `[{"identity_label":"alice","method":"GET",` +
		`"url":"https://user:PASSSECRET@127.0.0.1/data?api_key=` + value +
		`&view=full#FRAGSECRET","status":200,` +
		`"request_body":"","response_body":""}]`
	if err := os.WriteFile(foreign, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadExchanges(foreign)
	if err != nil || len(loaded) != 1 {
		t.Fatalf("LoadExchanges = %v, %v", loaded, err)
	}
	if !strings.Contains(loaded[0].URL, "api_key="+value) {
		t.Errorf("loaded URL lost credential-param evidence: %q", loaded[0].URL)
	}
	if strings.Contains(loaded[0].URL, "PASSSECRET") ||
		strings.Contains(loaded[0].URL, "FRAGSECRET") {
		t.Errorf("loaded URL kept userinfo/fragment: %q", loaded[0].URL)
	}
	out := filepath.Join(dir, "re-export.json")
	if err := DumpExchanges(loaded, out); err != nil {
		t.Fatal(err)
	}
	dumped, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(dumped), value) {
		t.Errorf("re-export leaked credential-param value:\n%s", dumped)
	}
	if !strings.Contains(string(dumped), "view=full") {
		t.Errorf("re-export lost ordinary parameter evidence:\n%s", dumped)
	}
}
