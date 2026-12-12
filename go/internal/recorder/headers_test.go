package recorder

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Secrets used only to prove they never land in a recording.
const (
	secretToken  = "SECRET-TOKEN-DO-NOT-STORE"
	secretCookie = "SECRET-COOKIE-DO-NOT-STORE"
	secretAPIKey = "SECRET-APIKEY-DO-NOT-STORE"
	secretNovel  = "SECRET-NOVEL-HEADER-DO-NOT-STORE"
)

func headerServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Set-Cookie", "session="+secretCookie)
		w.Header().Set("X-Custom-Secret", secretNovel)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	}))
}

func TestHeaderCaptureOffByDefault(t *testing.T) {
	server := headerServer()
	defer server.Close()
	rec := newRecorder(t, alice)
	ex, err := rec.Request("GET", server.URL+"/api", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if ex.RequestHeaders != nil || ex.ResponseHeaders != nil {
		t.Fatalf("headers captured without opt-in: %+v", ex)
	}
	path := filepath.Join(t.TempDir(), "export.json")
	if err := rec.Export(path); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "headers") {
		t.Fatalf("default export mentions headers:\n%s", raw)
	}
}

func TestHeaderCaptureStoresNamesAndAllowlistedValuesOnly(t *testing.T) {
	server := headerServer()
	defer server.Close()
	id := models.Identity{
		Label: "alice",
		AuthHeaders: map[string]string{
			"Authorization": "Bearer " + secretToken,
			"X-Api-Key":     secretAPIKey,
		},
		Cookies: map[string]string{"session": secretCookie},
	}
	rec := newRecorder(t, id)
	rec.SetHeaderCapture(true)
	ex, err := rec.Request("GET", server.URL+"/api", map[string]string{"X-Novel-Auth": secretNovel}, "")
	if err != nil {
		t.Fatal(err)
	}
	// Presence known, values redacted — including the
	// novel header nobody classified (allowlist property).
	for _, name := range []string{"authorization", "cookie", "x-api-key", "x-novel-auth"} {
		if !models.HasHeader(ex.RequestHeaders, name) {
			t.Errorf("request header %s presence not recorded: %+v", name, ex.RequestHeaders)
		}
		if v, ok := models.HeaderValue(ex.RequestHeaders, name); ok || v != "" {
			t.Errorf("request header %s value stored: %q", name, v)
		}
	}
	if !models.HasHeader(ex.ResponseHeaders, "set-cookie") {
		t.Errorf("set-cookie presence not recorded: %+v", ex.ResponseHeaders)
	}
	if v, ok := models.HeaderValue(ex.ResponseHeaders, "cache-control"); !ok || v != "public, max-age=60" {
		t.Errorf("cache-control = %q, %v", v, ok)
	}
	if v, ok := models.HeaderValue(ex.ResponseHeaders, "access-control-allow-origin"); !ok || v != "*" {
		t.Errorf("acao = %q, %v", v, ok)
	}
	// No secret anywhere in the exported file.
	path := filepath.Join(t.TempDir(), "export.json")
	if err := rec.Export(path); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	for _, secret := range []string{secretToken, secretCookie, secretAPIKey, secretNovel} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("secret %q in export:\n%s", secret, raw)
		}
	}
	// Round-trip preserves records.
	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || !models.HasHeader(loaded[0].RequestHeaders, "authorization") {
		t.Fatalf("round-trip lost header records: %+v", loaded)
	}
}

func TestOldRecordingWithoutHeadersStillParses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.json")
	old := `[{"identity_label":"alice","method":"GET","url":"http://127.0.0.1/api","status":200,"request_body":"","response_body":"{}"}]`
	if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || loaded[0].RequestHeaders != nil || loaded[0].ResponseHeaders != nil {
		t.Fatalf("old recording = %+v", loaded)
	}
}

func TestForeignExportSecretValueDroppedOnLoadAndReexport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "foreign.json")
	foreign := `[{"identity_label":"alice","method":"GET","url":"http://127.0.0.1/api","status":200,` +
		`"request_body":"","response_body":"{}",` +
		`"request_headers":[{"name":"Authorization","present":true,"value":"Bearer ` + secretToken + `"},` +
		`{"name":"cache-control","present":true,"value":"no-store"}]}]`
	if err := os.WriteFile(path, []byte(foreign), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := models.HeaderValue(loaded[0].RequestHeaders, "authorization"); ok || v != "" {
		t.Fatalf("foreign secret value survived load: %q", v)
	}
	out := filepath.Join(t.TempDir(), "reexport.json")
	if err := DumpExchanges(loaded, out); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(out)
	if strings.Contains(string(raw), secretToken) {
		t.Fatalf("secret re-exported:\n%s", raw)
	}
	// A hand-built Exchange cannot smuggle one either.
	smuggled := []models.Exchange{{
		IdentityLabel: "alice", Method: "GET", URL: "http://127.0.0.1/api", Status: 200,
		RequestHeaders: []models.HeaderRecord{{Name: "cookie", Present: true, Value: secretCookie}},
	}}
	if err := DumpExchanges(smuggled, out); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(out)
	if strings.Contains(string(raw), secretCookie) {
		t.Fatalf("hand-built secret exported:\n%s", raw)
	}
}

func TestMalformedHeaderRecordsRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	bad := `[{"identity_label":"alice","method":"GET","url":"http://127.0.0.1/api","status":200,` +
		`"request_body":"","response_body":"{}",` +
		`"response_headers":[{"present":true}]}]`
	if err := os.WriteFile(path, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadExchanges(path); err == nil {
		t.Fatal("malformed header record accepted")
	}
}

func TestSanitizeHeadersMergesAndCaps(t *testing.T) {
	in := []models.HeaderRecord{
		{Name: "Cache-Control", Present: true, Value: "public"},
		{Name: "cache-control", Present: true, Value: "max-age=60"},
		{Name: "Authorization", Present: true, Value: "Bearer " + secretToken},
		{Name: "bad name", Present: true, Value: "x"},
		{Name: "content-security-policy", Present: true, Value: "script-src 'nonce-abc'"},
		{Name: "location", Present: true, Value: "https://x.test/reset?token=" + secretToken},
	}
	out := SanitizeHeaders(in)
	if v, ok := models.HeaderValue(out, "cache-control"); !ok || v != "public, max-age=60" {
		t.Fatalf("merged cache-control = %q, %v (%+v)", v, ok, out)
	}
	for _, name := range []string{"authorization", "content-security-policy", "location"} {
		if !models.HasHeader(out, name) {
			t.Errorf("%s presence lost", name)
		}
		if v, ok := models.HeaderValue(out, name); ok || v != "" {
			t.Errorf("%s value stored: %q", name, v)
		}
	}
	if models.HasHeader(out, "bad name") {
		t.Error("invalid header name kept")
	}
	// Over-long allowlisted value drops to presence-only.
	long := SanitizeHeaders([]models.HeaderRecord{
		{Name: "cache-control", Present: true, Value: strings.Repeat("a", maxHeaderValueBytes+1)},
	})
	if v, ok := models.HeaderValue(long, "cache-control"); ok || v != "" {
		t.Fatalf("over-long value stored (%d bytes)", len(v))
	}
	if !ValueAllowlisted("Cache-Control") || ValueAllowlisted("authorization") ||
		ValueAllowlisted("set-cookie") || ValueAllowlisted("content-security-policy") {
		t.Fatal("allowlist classification wrong")
	}
}

func TestLoadHarHeaderCaptureOptIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.har")
	har := `{"log":{"entries":[{"request":{"method":"GET","url":"http://127.0.0.1/api",` +
		`"headers":[{"name":"Authorization","value":"Bearer ` + secretToken + `"},` +
		`{"name":"Origin","value":"https://app.example.test"}]},` +
		`"response":{"status":200,"headers":[{"name":"Cache-Control","value":"no-store"},` +
		`{"name":"Set-Cookie","value":"session=` + secretCookie + `"}],` +
		`"content":{"text":"{}"}}}]}}`
	if err := os.WriteFile(path, []byte(har), 0o644); err != nil {
		t.Fatal(err)
	}
	plain, err := LoadHar(path, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if plain[0].RequestHeaders != nil || plain[0].ResponseHeaders != nil {
		t.Fatalf("HAR headers imported without opt-in: %+v", plain[0])
	}
	withHeaders, err := LoadHarWithHeaders(path, "alice", true)
	if err != nil {
		t.Fatal(err)
	}
	ex := withHeaders[0]
	if !models.HasHeader(ex.RequestHeaders, "authorization") {
		t.Errorf("authorization presence missing: %+v", ex.RequestHeaders)
	}
	if v, ok := models.HeaderValue(ex.RequestHeaders, "origin"); !ok || v != "https://app.example.test" {
		t.Errorf("origin = %q, %v", v, ok)
	}
	if v, ok := models.HeaderValue(ex.ResponseHeaders, "set-cookie"); ok || v != "" {
		t.Errorf("set-cookie value stored: %q", v)
	}
	out := filepath.Join(t.TempDir(), "export.json")
	if err := DumpExchanges(withHeaders, out); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(out)
	for _, secret := range []string{secretToken, secretCookie} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("HAR secret %q exported:\n%s", secret, raw)
		}
	}
}

func TestSetCookieAttributeFlagsCapturedNameValueDiscarded(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session_id="+secretCookie+"; Path=/; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "theme=dark; Path=/")
		w.Header().Add("Set-Cookie", "__Host-auth_token="+secretToken+"; Secure; HttpOnly; SameSite=Strict; Path=/")
		w.Write([]byte(`{}`))
	}))
	defer server.Close()
	rec := newRecorder(t, alice)
	rec.SetHeaderCapture(true)
	ex, err := rec.Request("GET", server.URL+"/login", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var cookies []models.CookieFlags
	for _, h := range ex.ResponseHeaders {
		if h.Name == "set-cookie" {
			cookies = h.Cookies
			if h.Value != "" {
				t.Fatalf("set-cookie value stored: %q", h.Value)
			}
		}
	}
	if len(cookies) != 3 {
		t.Fatalf("cookies = %+v", cookies)
	}
	// Order follows capture order after merging.
	if !cookies[0].SessionLike || cookies[0].Secure || !cookies[0].HTTPOnly ||
		cookies[0].SameSite != "lax" || !cookies[0].PathPresent {
		t.Errorf("session cookie flags = %+v", cookies[0])
	}
	if cookies[1].SessionLike {
		t.Errorf("theme cookie marked session-like: %+v", cookies[1])
	}
	if !cookies[2].SessionLike || !cookies[2].Secure || cookies[2].SameSite != "strict" {
		t.Errorf("auth cookie flags = %+v", cookies[2])
	}
	path := filepath.Join(t.TempDir(), "export.json")
	if err := rec.Export(path); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	for _, planted := range []string{secretCookie, secretToken,
		"session_id", "auth_token", "theme"} {
		if strings.Contains(string(raw), planted) {
			t.Fatalf("%q in export:\n%s", planted, raw)
		}
	}
	if !strings.Contains(string(raw), `"session_like": true`) {
		t.Fatalf("cookie flags not exported:\n%s", raw)
	}
	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range loaded[0].ResponseHeaders {
		if h.Name == "set-cookie" && len(h.Cookies) == 3 && h.Cookies[0].SessionLike {
			found = true
		}
	}
	if !found {
		t.Fatalf("cookie flags lost on round-trip: %+v", loaded[0].ResponseHeaders)
	}
}

func TestForeignCookieFieldsCannotSmuggleSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "foreign.json")
	foreign := `[{"identity_label":"alice","method":"GET","url":"https://api.example.test/","status":200,` +
		`"request_body":"","response_body":"{}",` +
		`"response_headers":[{"name":"set-cookie","present":true,"value":"session=` + secretCookie + `",` +
		`"cookies":[{"name":"session","value":"` + secretCookie + `","session_like":true,` +
		`"samesite":"` + secretToken + `","secure":true}]},` +
		`{"name":"x-custom","present":true,"cookies":[{"session_like":true,"samesite":"lax"}]}]}]`
	if err := os.WriteFile(path, []byte(foreign), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range loaded[0].ResponseHeaders {
		if h.Name == "x-custom" && len(h.Cookies) != 0 {
			t.Fatalf("cookie flags kept on non-set-cookie header: %+v", h)
		}
		if h.Name == "set-cookie" {
			if len(h.Cookies) != 1 || h.Cookies[0].SameSite != "invalid" {
				t.Fatalf("planted samesite not coerced to category: %+v", h.Cookies)
			}
		}
	}
	out := filepath.Join(t.TempDir(), "reexport.json")
	if err := DumpExchanges(loaded, out); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(out)
	for _, secret := range []string{secretCookie, secretToken} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("secret re-exported:\n%s", raw)
		}
	}
	// Hand-built Exchange with a planted SameSite likewise.
	smuggled := []models.Exchange{{
		IdentityLabel: "alice", Method: "GET", URL: "https://api.example.test/", Status: 200,
		ResponseHeaders: []models.HeaderRecord{{Name: "set-cookie", Present: true,
			Cookies: []models.CookieFlags{{SessionLike: true, SameSite: secretToken}}}},
	}}
	if err := DumpExchanges(smuggled, out); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(out)
	if strings.Contains(string(raw), secretToken) {
		t.Fatalf("hand-built cookie secret exported:\n%s", raw)
	}
}

func TestSessionLikeCookieNameHeuristic(t *testing.T) {
	for name, want := range map[string]bool{
		"session": true, "session_id": true, "PHPSESSID": true,
		"JSESSIONID": true, "connect.sid": true, "auth_token": true,
		"access_token": true, "__Host-session": true, "jwt": true,
		"theme": false, "lang": false, "consent": false, "a3f9": false,
	} {
		if got := sessionLikeCookieName(name); got != want {
			t.Errorf("sessionLikeCookieName(%q) = %v, want %v", name, got, want)
		}
	}
	// Attribute parsing edge shapes.
	flags := parseSetCookie("session=abc; samesite; Secure")
	if flags.SameSite != "invalid" || !flags.Secure || flags.PathPresent {
		t.Errorf("bare samesite flags = %+v", flags)
	}
	flags = parseSetCookie("session=abc; SameSite=None; Path=")
	if flags.SameSite != "none" || flags.PathPresent {
		t.Errorf("empty path flags = %+v", flags)
	}
}

func TestLoadHarSetCookieFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.har")
	har := `{"log":{"entries":[{"request":{"method":"GET","url":"https://api.example.test/",` +
		`"headers":[]},` +
		`"response":{"status":200,"headers":[{"name":"Set-Cookie",` +
		`"value":"session=` + secretCookie + `; HttpOnly; SameSite=Lax; Path=/"}],` +
		`"content":{"text":"{}"}}}]}}`
	if err := os.WriteFile(path, []byte(har), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadHarWithHeaders(path, "alice", true)
	if err != nil {
		t.Fatal(err)
	}
	var cookies []models.CookieFlags
	for _, h := range loaded[0].ResponseHeaders {
		if h.Name == "set-cookie" {
			cookies = h.Cookies
		}
	}
	if len(cookies) != 1 || !cookies[0].SessionLike || !cookies[0].HTTPOnly ||
		cookies[0].SameSite != "lax" || cookies[0].Secure {
		t.Fatalf("HAR cookie flags = %+v", cookies)
	}
	out := filepath.Join(t.TempDir(), "export.json")
	if err := DumpExchanges(loaded, out); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(out)
	if strings.Contains(string(raw), secretCookie) {
		t.Fatalf("HAR cookie secret exported:\n%s", raw)
	}
}

// Cookie prefix capture (2026-12-12): __Host-/__Secure-
// categories, Domain presence and Path=/ are recorded as
// flags; the name and value are still discarded, and the
// sanitizer coerces a planted prefix to "".
func TestCookiePrefixCapture(t *testing.T) {
	flags := parseSetCookie("__Host-session=abc; Secure; Path=/; HttpOnly")
	if flags.Prefix != "host" || !flags.PathRoot || flags.DomainPresent || !flags.SessionLike {
		t.Fatalf("host flags = %+v", flags)
	}
	flags = parseSetCookie("__Secure-token=abc; Domain=example.test; Path=/app")
	if flags.Prefix != "secure" || !flags.DomainPresent || flags.PathRoot || !flags.PathPresent {
		t.Fatalf("secure flags = %+v", flags)
	}
	flags = parseSetCookie("plain=abc; Secure")
	if flags.Prefix != "" {
		t.Fatalf("plain flags = %+v", flags)
	}
	if got := sanitizeCookieFlags(models.CookieFlags{Prefix: "planted-secret"}); got.Prefix != "" {
		t.Fatalf("sanitized prefix = %q", got.Prefix)
	}
	if got := sanitizeCookieFlags(models.CookieFlags{Prefix: "HOST"}); got.Prefix != "host" {
		t.Fatalf("sanitized HOST = %q", got.Prefix)
	}
}

// Wrong-case prefixes are recorded as "-case" categories
// (panel round 4): browsers match __Host-/__Secure-
// case-sensitively, so __HOST- must not read as "host".
func TestCookiePrefixWrongCaseCapture(t *testing.T) {
	if got := parseSetCookie("__HOST-session=abc; Secure; Path=/"); got.Prefix != "host-case" {
		t.Fatalf("__HOST- prefix = %q", got.Prefix)
	}
	if got := parseSetCookie("__SECURE-token=abc; Secure"); got.Prefix != "secure-case" {
		t.Fatalf("__SECURE- prefix = %q", got.Prefix)
	}
	if got := sanitizeCookieFlags(models.CookieFlags{Prefix: "host-case"}); got.Prefix != "host-case" {
		t.Fatalf("sanitized host-case = %q", got.Prefix)
	}
}

// Prefix flags round-trip through export/load, and a
// planted prefix string in a foreign export is coerced
// to "" rather than stored (2026-12-12).
func TestCookiePrefixRoundTripAndPlanted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "export.json")
	exchanges := []models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 302,
		URL: "https://app.example.test/login",
		ResponseHeaders: []models.HeaderRecord{
			{Name: "set-cookie", Present: true, Cookies: []models.CookieFlags{
				{SessionLike: true, Secure: true, PathPresent: true,
					Prefix: "host", PathRoot: true},
				{Prefix: "secure-case", DomainPresent: true},
			}},
		},
	}}
	if err := DumpExchanges(exchanges, path); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	for _, want := range []string{`"prefix": "host"`, `"path_root": true`,
		`"prefix": "secure-case"`, `"domain_present": true`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("export missing %s:\n%s", want, raw)
		}
	}
	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatal(err)
	}
	cookies := loaded[0].ResponseHeaders[0].Cookies
	if len(cookies) != 2 || cookies[0].Prefix != "host" || !cookies[0].PathRoot ||
		cookies[1].Prefix != "secure-case" || !cookies[1].DomainPresent {
		t.Fatalf("round-trip cookies = %+v", cookies)
	}
	foreign := filepath.Join(t.TempDir(), "foreign.json")
	body := `[{"identity_label":"alice","method":"GET","url":"https://api.example.test/","status":200,` +
		`"request_body":"","response_body":"{}",` +
		`"response_headers":[{"name":"set-cookie","present":true,` +
		`"cookies":[{"prefix":"` + secretToken + `","secure":true}]}]}]`
	if err := os.WriteFile(foreign, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadExchanges(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded[0].ResponseHeaders[0].Cookies[0].Prefix; got != "" {
		t.Fatalf("planted prefix stored: %q", got)
	}
}

// HAR import captures the prefix category from a raw
// __Host- Set-Cookie without storing name or value.
func TestLoadHarHostPrefixFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.har")
	har := `{"log":{"entries":[{"request":{"method":"POST","url":"https://api.example.test/login",` +
		`"headers":[]},` +
		`"response":{"status":302,"headers":[{"name":"Set-Cookie",` +
		`"value":"__Host-session=` + secretCookie + `; Secure; HttpOnly; Path=/; SameSite=Strict"}],` +
		`"content":{"text":""}}}]}}`
	if err := os.WriteFile(path, []byte(har), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadHarWithHeaders(path, "alice", true)
	if err != nil {
		t.Fatal(err)
	}
	var cookies []models.CookieFlags
	for _, h := range loaded[0].ResponseHeaders {
		if h.Name == "set-cookie" {
			cookies = h.Cookies
		}
	}
	if len(cookies) != 1 || cookies[0].Prefix != "host" || !cookies[0].PathRoot ||
		cookies[0].DomainPresent || !cookies[0].Secure {
		t.Fatalf("HAR host-prefix flags = %+v", cookies)
	}
	out := filepath.Join(t.TempDir(), "export.json")
	if err := DumpExchanges(loaded, out); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(out)
	if strings.Contains(string(raw), secretCookie) ||
		strings.Contains(string(raw), "__Host-session") {
		t.Fatalf("HAR cookie name/value exported:\n%s", raw)
	}
}

// DumpExchanges write errors surface (2026-12-12 extra
// hardening): exporting onto a directory must fail loudly,
// never report success with nothing written.
func TestDumpExchangesWriteError(t *testing.T) {
	if err := DumpExchanges(nil, t.TempDir()); err == nil {
		t.Fatal("DumpExchanges to a directory succeeded")
	}
}

// Session-like segment shapes (2026-12-12 extra
// hardening): dotted/hyphenated segment names and
// prefix-stripped names.
func TestSessionLikeSegmentShapes(t *testing.T) {
	for name, want := range map[string]bool{
		"app.sid": true, "app-sess": true, "x_phpsessid": true,
		"__Secure-auth": true, "__Host-token": true,
		"connect": true, "consent_id": false, "theme_pref": false,
		"": false, "sidney": false,
	} {
		if got := sessionLikeCookieName(name); got != want {
			t.Fatalf("sessionLikeCookieName(%q) = %v, want %v", name, got, want)
		}
	}
}
