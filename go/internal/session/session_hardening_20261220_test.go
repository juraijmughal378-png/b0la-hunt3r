package session

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Wave5-K 2026-12-20 adversarial hardening. Fake values only.

// Same token planted Bearer-prefixed for one label and raw in a
// cookie for another is still one principal: masquerade.
func TestWave5KBearerVsCookieMasqueradeRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"token":"tok-shared-1"}`))
	}))
	defer srv.Close()
	m := NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	alice := LoginFlow{Label: "alice", LoginURL: srv.URL + "/login",
		TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}
	bob := LoginFlow{Label: "bob", LoginURL: srv.URL + "/login",
		TokenJSONPath: "token", CookieNames: []string{"token"}}
	if err := m.Add(alice, Credentials{Email: "alice@lab.local", Password: "pw-a"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(bob, Credentials{Email: "bob@lab.local", Password: "pw-b"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login("bob"); err == nil {
		t.Fatal("bearer-vs-cookie same token accepted as second identity")
	}
	if _, ok := m.Identity("bob"); ok {
		t.Fatal("masquerade session stored")
	}
}

// Two labels for the same account (same email, any case) on the
// same host manufacture cross-identity proof even when the server
// rotates tokens per login. Same email on a different host is a
// different principal and stays allowed.
func TestWave5KSameEmailSameHostRefused(t *testing.T) {
	m := NewSessionManager(nil, scope.NewScope("127.0.0.1", "other.lab"))
	mk := func(label, url string) LoginFlow {
		return LoginFlow{Label: label, LoginURL: url, TokenJSONPath: "token",
			HeaderName: "Authorization", BearerPrefix: true}
	}
	if err := m.Add(mk("alice", "http://127.0.0.1:8080/login"),
		Credentials{Email: "Alice@Lab.local", Password: "pw-a"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(mk("alice2", "http://127.0.0.1:9090/login"),
		Credentials{Email: "alice@lab.local", Password: "pw-a"}); err == nil {
		t.Fatal("same email same host under second label accepted")
	}
	if err := m.Add(mk("alice-other", "http://other.lab/login"),
		Credentials{Email: "alice@lab.local", Password: "pw-a"}); err != nil {
		t.Fatalf("same email different host refused: %v", err)
	}
}

func TestWave5KCredentialsStringCannotInjectLogLines(t *testing.T) {
	s := Credentials{Email: "a@lab.local\nFAKE-LOG\u202e", Password: "pw"}.String()
	if strings.ContainsAny(s, "\n\r\u202e") {
		t.Fatalf("credentials string injects: %q", s)
	}
	if strings.Contains(s, "pw") && !strings.Contains(s, "<redacted>") {
		t.Fatalf("password printed: %q", s)
	}
}

func TestWave5KFlowValidationShapes(t *testing.T) {
	base := LoginFlow{Label: "alice", LoginURL: "http://127.0.0.1:8080/login",
		TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}
	bad := map[string]func(*LoginFlow){
		"schemeless URL":   func(f *LoginFlow) { f.LoginURL = "127.0.0.1:8080/login" },
		"relative URL":     func(f *LoginFlow) { f.LoginURL = "/login" },
		"ftp URL":          func(f *LoginFlow) { f.LoginURL = "ftp://127.0.0.1/login" },
		"bearer no header": func(f *LoginFlow) { f.HeaderName = ""; f.CookieNames = []string{"token"} },
		"oversized label":  func(f *LoginFlow) { f.Label = strings.Repeat("a", 129) },
		"oversized header": func(f *LoginFlow) { f.HeaderName = "X-" + strings.Repeat("a", 200) },
		"too many cookies": func(f *LoginFlow) {
			for i := 0; i < 40; i++ {
				f.CookieNames = append(f.CookieNames, fmt.Sprintf("c%d", i))
			}
		},
		"oversized cookie":  func(f *LoginFlow) { f.CookieNames = []string{strings.Repeat("c", 200)} },
		"deep token path":   func(f *LoginFlow) { f.TokenJSONPath = strings.Repeat("a.", 20) + "token" },
		"control path part": func(f *LoginFlow) { f.TokenJSONPath = "auth\x01.token" },
		"bidi path part":    func(f *LoginFlow) { f.TokenJSONPath = "auth\u202e.token" },
		"oversized path part": func(f *LoginFlow) {
			f.TokenJSONPath = strings.Repeat("a", 200)
		},
		"oversized URL": func(f *LoginFlow) {
			f.LoginURL = "http://127.0.0.1/" + strings.Repeat("a", 9000)
		},
	}
	for name, mutate := range bad {
		f := base
		mutate(&f)
		if err := f.Validate(); err == nil {
			t.Fatalf("%s accepted: %+v", name, f)
		}
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("base flow refused: %v", err)
	}
	// Oversized credentials are refused before traffic.
	m := NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	if err := m.Add(base, Credentials{Email: strings.Repeat("a", 400) + "@lab.local",
		Password: "pw"}); err == nil {
		t.Fatal("oversized email accepted")
	}
	if err := m.Add(base, Credentials{Email: "a@lab.local",
		Password: strings.Repeat("p", 5000)}); err == nil {
		t.Fatal("oversized password accepted")
	}
}

func TestWave5KParseStrictTopLevelAndEmpty(t *testing.T) {
	flow := map[string]any{"label": "alice", "login_url": "http://127.0.0.1/login",
		"token_json_path": "token", "header_name": "Authorization"}
	if _, err := ParseLoginFlows(map[string]any{
		"flows": []any{flow}, "flowz": []any{},
	}); err == nil {
		t.Fatal("unknown top-level flows key accepted")
	}
	if _, err := ParseLoginFlows(map[string]any{"flows": []any{}}); err == nil {
		t.Fatal("empty flows list accepted")
	}
	cred := map[string]any{"email": "a@lab.local", "password": "pw"}
	if _, err := ParseCredentials(map[string]any{
		"credentials": map[string]any{"alice": cred}, "extra": true,
	}); err == nil {
		t.Fatal("unknown top-level credentials key accepted")
	}
	if _, err := ParseCredentials(map[string]any{
		"credentials": map[string]any{},
	}); err == nil {
		t.Fatal("empty credentials accepted")
	}
}

// A JWT whose exp/nbf are quoted numbers is still provably dead.
func TestWave5KQuotedJWTTimeClaimsRejected(t *testing.T) {
	mk := func(claims string) string {
		enc := func(s string) string {
			return base64.RawURLEncoding.EncodeToString([]byte(s))
		}
		return enc(`{"alg":"none"}`) + "." + enc(claims) + ".sig"
	}
	past := time.Now().Add(-time.Hour).Unix()
	future := time.Now().Add(time.Hour).Unix()
	for name, claims := range map[string]string{
		"quoted exp past":   fmt.Sprintf(`{"exp":"%d"}`, past),
		"quoted nbf future": fmt.Sprintf(`{"nbf":"%d"}`, future),
	} {
		body := []byte(fmt.Sprintf(`{"token":%q}`, mk(claims)))
		if _, err := extractToken(body, "token"); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	live := []byte(fmt.Sprintf(`{"token":%q}`,
		mk(fmt.Sprintf(`{"exp":"%d"}`, future))))
	if _, err := extractToken(live, "token"); err != nil {
		t.Fatalf("live quoted exp refused: %v", err)
	}
}

// Nil and zero-value managers refuse cleanly instead of panicking.
func TestWave5KNilAndZeroManager(t *testing.T) {
	var nilM *SessionManager
	flow := LoginFlow{Label: "alice", LoginURL: "http://127.0.0.1/login",
		TokenJSONPath: "token", HeaderName: "Authorization"}
	if err := nilM.Add(flow, Credentials{Email: "a@lab.local", Password: "pw"}); err == nil {
		t.Fatal("nil manager Add accepted")
	}
	if _, err := nilM.Login("alice"); err == nil {
		t.Fatal("nil manager Login accepted")
	}
	if err := nilM.LoginAll(); err == nil {
		t.Fatal("nil manager LoginAll accepted")
	}
	if _, ok := nilM.Identity("alice"); ok {
		t.Fatal("nil manager Identity present")
	}
	if got := nilM.Labels(); len(got) != 0 {
		t.Fatalf("nil manager Labels = %v", got)
	}
	if _, _, err := nilM.EnsureFresh("alice",
		func(models.Identity) (int, error) { return 200, nil }); err == nil {
		t.Fatal("nil manager EnsureFresh accepted")
	}

	zero := &SessionManager{}
	if err := zero.Add(flow, Credentials{Email: "a@lab.local", Password: "pw"}); err != nil {
		t.Fatalf("zero manager Add: %v", err)
	}
	if got := zero.Labels(); len(got) != 1 || got[0] != "alice" {
		t.Fatalf("zero manager Labels = %v", got)
	}
	if _, ok := zero.Identity("alice"); ok {
		t.Fatal("zero manager Identity present before login")
	}
}
