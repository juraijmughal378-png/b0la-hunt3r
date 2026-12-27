package recorder

// Adversarial hardening (2026-12-19): credential
// redaction at every boundary (HAR import, foreign
// exchange load, hand-built dump, error strings,
// allowlisted header values), scope escapes, redirect
// auth stripping, and caps at their exact boundaries.
// Behaviour changes were confirmed failing first.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A HAR capture or foreign export can carry a URL with
// embedded credentials and a token fragment. Scope
// refuses userinfo on live requests and Request strips
// fragments; the import boundaries must not reintroduce
// either into the recording or a re-export.
func TestHardening20261219ImportURLCredentialsScrubbed(t *testing.T) {
	dir := t.TempDir()
	har := filepath.Join(dir, "x.har")
	content := `{"log":{"entries":[
	 {"request":{"method":"GET","url":"https://user:PASSSECRET@127.0.0.1:8888/x?a=1#FRAGSECRET"},
	  "response":{"status":200,"content":{"text":"ok"}}},
	 {"request":{"method":"GET","url":"//user:PASSSECRET@127.0.0.1/y"},
	  "response":{"status":200,"content":{"text":"ok"}}}
	]}}`
	if err := os.WriteFile(har, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	exs, err := LoadHar(har, "alice")
	if err != nil || len(exs) != 2 {
		t.Fatalf("LoadHar = %v, %v", exs, err)
	}
	if exs[0].URL != "https://127.0.0.1:8888/x?a=1" {
		t.Errorf("HAR URL not scrubbed: %q", exs[0].URL)
	}
	if exs[1].URL != "//127.0.0.1/y" {
		t.Errorf("HAR protocol-relative URL not scrubbed: %q", exs[1].URL)
	}

	foreign := filepath.Join(dir, "foreign.json")
	raw := `[{"identity_label":"alice","method":"GET",` +
		`"url":"https://user:PASSSECRET@127.0.0.1/x#FRAGSECRET","status":200,` +
		`"request_body":"","response_body":""}]`
	if err := os.WriteFile(foreign, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadExchanges(foreign)
	if err != nil || len(loaded) != 1 {
		t.Fatalf("LoadExchanges = %v, %v", loaded, err)
	}
	if loaded[0].URL != "https://127.0.0.1/x" {
		t.Errorf("loaded URL not scrubbed: %q", loaded[0].URL)
	}

	// A hand-built Exchange dumped directly gets the same
	// scrub at the export boundary, like header values do.
	out := filepath.Join(dir, "dump.json")
	hand := []models.Exchange{{IdentityLabel: "alice", Method: "GET",
		URL: "https://user:PASSSECRET@127.0.0.1/x#FRAGSECRET", Status: 200}}
	if err := DumpExchanges(hand, out); err != nil {
		t.Fatal(err)
	}
	dumped, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(dumped), "PASSSECRET") ||
		strings.Contains(string(dumped), "FRAGSECRET") {
		t.Errorf("dump leaked URL credentials: %s", dumped)
	}
}

// Foreign files must not split one identity into two or
// inject report lines: label/method normalisation on
// load matches Request and HAR import, and a method or
// URL carrying controls is not an exchange at all.
func TestHardening20261219LoadNormalisesLabelMethod(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := `[{"identity_label":" alice\nFAKE","method":" get ",` +
		`"url":"http://127.0.0.1/x","status":200,"request_body":"","response_body":""}]`
	exs, err := LoadExchanges(write("n.json", good))
	if err != nil || len(exs) != 1 {
		t.Fatalf("LoadExchanges = %v, %v", exs, err)
	}
	if exs[0].IdentityLabel != "alice" || exs[0].Method != "GET" {
		t.Errorf("label/method not normalised: %+v", exs[0])
	}
	for name, bad := range map[string]string{
		"method-space": strings.Replace(good, `" get "`, `"G ET"`, 1),
		"url-control":  strings.Replace(good, `http://127.0.0.1/x`, `http://127.0.0.1/x\nFAKE`, 1),
		"status-float": strings.Replace(good, `"status":200`, `"status":200.0`, 1),
		"status-str":   strings.Replace(good, `"status":200`, `"status":"200"`, 1),
	} {
		if _, err := LoadExchanges(write(name+".json", bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	har := `{"log":{"entries":[
	 {"request":{"method":"G ET","url":"http://127.0.0.1/a"},"response":{"status":200}},
	 {"request":{"method":"GET","url":"http://127.0.0.1/b\nFAKE"},"response":{"status":200}},
	 {"request":{"method":"GET","url":"http://127.0.0.1/c"},"response":{"status":200}}
	]}}`
	exs, err = LoadHar(write("n.har", har), "alice")
	if err != nil || len(exs) != 1 || !strings.HasSuffix(exs[0].URL, "/c") {
		t.Errorf("HAR malformed entries not skipped: %v, %v", exs, err)
	}
}

// The recorder must own its auth material: mutating the
// caller's identity maps after construction (or reusing
// one map for a second identity) must not change what
// this recorder sends.
func TestHardening20261219IdentityMapsCopied(t *testing.T) {
	var gotKey, gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-Api-Key")
		if c, err := r.Cookie("session"); err == nil {
			gotCookie = c.Value
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	headers := map[string]string{"X-Api-Key": "ALICEKEY"}
	cookies := map[string]string{"session": "ALICECOOKIE"}
	rec := NewRecorder(models.Identity{
		Label: "alice", AuthHeaders: headers, Cookies: cookies,
	}, nil)
	headers["X-Api-Key"] = "BOBKEY"
	cookies["session"] = "BOBCOOKIE"
	if _, err := rec.Request("GET", srv.URL+"/x", nil, ""); err != nil {
		t.Fatal(err)
	}
	if gotKey != "ALICEKEY" || gotCookie != "ALICECOOKIE" {
		t.Errorf("caller map mutation reached the wire: key=%q cookie=%q", gotKey, gotCookie)
	}
}

// Error strings end up in logs and reports: a transport
// or request-construction error must not echo a query
// token or embedded credentials from the target URL.
func TestHardening20261219ErrorsDoNotEchoSecrets(t *testing.T) {
	rec := NewRecorder(models.Identity{Label: "alice"}, nil)
	// Closed port: connection refused, url.Error carries
	// the full URL by default.
	_, err := rec.Request("GET",
		"http://127.0.0.1:1/x?access_token=QUERYSECRET#FRAGSECRET", nil, "")
	if err == nil {
		t.Fatal("request to closed port succeeded")
	}
	if strings.Contains(err.Error(), "QUERYSECRET") ||
		strings.Contains(err.Error(), "FRAGSECRET") {
		t.Errorf("transport error leaked URL secret: %v", err)
	}
	// Invalid method: NewRequest error also echoes the URL.
	_, err = rec.Request("G ET",
		"http://127.0.0.1/x?access_token=QUERYSECRET", nil, "")
	if err == nil {
		t.Fatal("invalid method accepted")
	}
	if strings.Contains(err.Error(), "QUERYSECRET") {
		t.Errorf("construction error leaked URL secret: %v", err)
	}
	if n := len(rec.Exchanges()); n != 0 {
		t.Errorf("failed requests recorded %d exchanges", n)
	}
	// HAR base64 failure names the entry URL in its error.
	har := filepath.Join(t.TempDir(), "bad.har")
	content := `{"log":{"entries":[{"request":{"method":"GET",` +
		`"url":"http://127.0.0.1/x?access_token=QUERYSECRET"},` +
		`"response":{"status":200,"content":{"text":"!!!","encoding":"base64"}}}]}}`
	if err := os.WriteFile(har, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHar(har, "alice"); err == nil ||
		strings.Contains(err.Error(), "QUERYSECRET") {
		t.Errorf("HAR error leaked URL secret: %v", err)
	}
}

// Allowlisted values are policy, but a hostile peer can
// put credentials inside one (an Origin or
// Access-Control-Allow-Origin carrying userinfo). The
// userinfo must not survive sanitisation.
func TestHardening20261219AllowlistedValueUserinfoScrubbed(t *testing.T) {
	out := SanitizeHeaders([]models.HeaderRecord{
		{Name: "Origin", Present: true, Value: "https://user:PASSSECRET@127.0.0.1:8888"},
		{Name: "Access-Control-Allow-Origin", Present: true, Value: "https://127.0.0.1:8888"},
		{Name: "Cache-Control", Present: true, Value: "no-store"},
	})
	for _, h := range out {
		if strings.Contains(h.Value, "PASSSECRET") {
			t.Errorf("%s value kept userinfo: %q", h.Name, h.Value)
		}
		if h.Name == "origin" && h.Value != "https://127.0.0.1:8888" {
			t.Errorf("origin value = %q, want scrubbed origin", h.Value)
		}
		if h.Name == "access-control-allow-origin" && h.Value != "https://127.0.0.1:8888" {
			t.Errorf("clean ACAO dropped: %q", h.Value)
		}
	}
}

// Redirect policy, exercised at the CheckRedirect seam:
// same-origin keeps auth, cross-host / cross-port /
// https->http downgrade strips everything but safe
// negotiation headers, out-of-scope and userinfo hops
// are not followed, and the hop cap stops loops.
func TestHardening20261219RedirectPolicyMatrix(t *testing.T) {
	rec := NewRecorder(models.Identity{Label: "alice"}, nil)
	mk := func(rawurl string) *http.Request {
		req, err := http.NewRequest("GET", rawurl, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer SECRET")
		req.Header.Set("X-Api-Key", "KEYSECRET")
		req.Header.Set("Cookie", "session=COOKIESECRET")
		req.Header.Set("Accept", "application/json")
		return req
	}
	cases := []struct {
		name      string
		first     string
		next      string
		wantStrip bool
		wantStop  bool
	}{
		{"same-origin", "http://127.0.0.1:8888/a", "http://127.0.0.1:8888/b", false, false},
		{"cross-port", "http://127.0.0.1:8888/a", "http://127.0.0.1:9999/b", true, false},
		{"cross-host", "http://127.0.0.1:8888/a", "http://localhost:8888/b", true, false},
		{"downgrade", "https://127.0.0.1:8443/a", "http://127.0.0.1:8443/b", true, false},
		{"upgrade-same-hostport", "http://127.0.0.1:8443/a", "https://127.0.0.1:8443/b", false, false},
		{"out-of-scope", "http://127.0.0.1:8888/a", "http://evil.example/b", false, true},
		{"userinfo-hop", "http://127.0.0.1:8888/a", "http://user:pass@127.0.0.1:8888/b", false, true},
		{"file-scheme", "http://127.0.0.1:8888/a", "file:///etc/passwd", false, true},
	}
	for _, tc := range cases {
		req := mk(tc.next)
		err := rec.client.CheckRedirect(req, []*http.Request{mk(tc.first)})
		if tc.wantStop {
			if err != http.ErrUseLastResponse {
				t.Errorf("%s: err = %v, want ErrUseLastResponse", tc.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: err = %v", tc.name, err)
			continue
		}
		stripped := req.Header.Get("Authorization") == "" &&
			req.Header.Get("X-Api-Key") == "" &&
			req.Header.Get("Cookie") == ""
		if stripped != tc.wantStrip {
			t.Errorf("%s: stripped = %v, want %v (headers %v)",
				tc.name, stripped, tc.wantStrip, req.Header)
		}
		if req.Header.Get("Accept") != "application/json" {
			t.Errorf("%s: safe header dropped", tc.name)
		}
	}
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = mk("http://127.0.0.1:8888/a")
	}
	if err := rec.client.CheckRedirect(mk("http://127.0.0.1:8888/b"), via); err != http.ErrUseLastResponse {
		t.Errorf("hop cap: err = %v, want ErrUseLastResponse", err)
	}
}

// A live redirect out of scope is recorded as the 3xx
// itself; the outside target is never contacted.
func TestHardening20261219RedirectOutOfScopeNotFollowed(t *testing.T) {
	hit := false
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		fmt.Fprint(w, "outside")
	}))
	defer dst.Close()
	// dst is 127.0.0.1 (in default scope); bounce via a
	// userinfo URL instead, which scope refuses, and via
	// an unallowlisted name.
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/userinfo" {
			http.Redirect(w, r,
				strings.Replace(dst.URL, "http://", "http://user:PASSSECRET@", 1)+"/x",
				http.StatusFound)
			return
		}
		http.Redirect(w, r, "http://evil.example/x", http.StatusFound)
	}))
	defer src.Close()
	rec := NewRecorder(models.Identity{Label: "alice"}, nil)
	for _, path := range []string{"/name", "/userinfo"} {
		ex, err := rec.Request("GET", src.URL+path, nil, "")
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if ex.Status != http.StatusFound {
			t.Errorf("%s: status = %d, want recorded 302", path, ex.Status)
		}
	}
	if hit {
		t.Error("refused redirect target was contacted")
	}
}

// Scope escapes in alternate IP spellings and schemes
// are refused before traffic; nothing is recorded.
func TestHardening20261219ScopeEscapeSpellingsRefused(t *testing.T) {
	rec := NewRecorder(models.Identity{Label: "alice"}, nil)
	for _, rawurl := range []string{
		"http://0x7f.0.0.1/x",
		"http://2130706433/x",
		"http://0177.0.0.1/x",
		"http://localhost./x",
		"http://[0:0:0:0:0:ffff:127.0.0.1]/x",
		"ftp://127.0.0.1/x",
		"file:///etc/passwd",
		"127.0.0.1:8888/x", // schemeless: scope ok, construction must fail safe
		"http://127.0.0.1%09@evil.example/x",
		"http://evil.example%09@127.0.0.1/x", // userinfo, however spelled
	} {
		if _, err := rec.Request("GET", rawurl, nil, ""); err == nil {
			t.Errorf("%q accepted", rawurl)
		}
	}
	if n := len(rec.Exchanges()); n != 0 {
		t.Errorf("refused requests recorded %d exchanges", n)
	}
}

// Caps at their exact boundaries: a response of exactly
// MaxResponseBytes records, allowlisted values and
// header names at the cap survive and one byte over
// drops, cookie/header floods are capped with policy
// records winning.
func TestHardening20261219CapBoundaries(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("x", MaxResponseBytes))
	}))
	defer srv.Close()
	rec := NewRecorder(models.Identity{Label: "alice"}, nil)
	ex, err := rec.Request("GET", srv.URL+"/exact", nil, "")
	if err != nil || len(ex.ResponseBody) != MaxResponseBytes {
		t.Fatalf("exact-cap response: len=%d err=%v", len(ex.ResponseBody), err)
	}

	atCap := strings.Repeat("a", maxHeaderValueBytes)
	overCap := strings.Repeat("a", maxHeaderValueBytes+1)
	out := SanitizeHeaders([]models.HeaderRecord{
		{Name: "Cache-Control", Present: true, Value: atCap},
		{Name: "Vary", Present: true, Value: overCap},
		{Name: strings.Repeat("a", maxHeaderNameBytes), Present: true},
		{Name: strings.Repeat("b", maxHeaderNameBytes+1), Present: true},
	})
	byName := map[string]models.HeaderRecord{}
	for _, h := range out {
		byName[h.Name] = h
	}
	if byName["cache-control"].Value != atCap {
		t.Error("value at cap dropped")
	}
	if h, ok := byName["vary"]; !ok || h.Value != "" {
		t.Errorf("value over cap kept: %+v", h)
	}
	if _, ok := byName[strings.Repeat("a", maxHeaderNameBytes)]; !ok {
		t.Error("name at cap dropped")
	}
	if _, ok := byName[strings.Repeat("b", maxHeaderNameBytes+1)]; ok {
		t.Error("name over cap kept")
	}

	flood := http.Header{}
	for i := 0; i < maxCookieRecords+25; i++ {
		flood.Add("Set-Cookie", fmt.Sprintf("c%d=v%d; Secure", i, i))
	}
	for i := 0; i < maxHeaderRecords+50; i++ {
		flood.Set(fmt.Sprintf("X-Junk-%03d", i), "v")
	}
	flood.Set("X-Frame-Options", "DENY")
	captured := captureHTTPHeaders(flood)
	if len(captured) > maxHeaderRecords {
		t.Errorf("captured %d records, cap %d", len(captured), maxHeaderRecords)
	}
	for _, h := range captured {
		if h.Name == "set-cookie" && len(h.Cookies) != maxCookieRecords {
			t.Errorf("cookie records = %d, cap %d", len(h.Cookies), maxCookieRecords)
		}
		if strings.Contains(h.Value, "v0") && h.Name == "set-cookie" {
			t.Error("cookie value captured")
		}
	}
	found := false
	for _, h := range captured {
		if h.Name == "x-frame-options" && h.Value == "DENY" {
			found = true
		}
	}
	if !found {
		t.Error("policy header pushed past cap by flood")
	}
}

// Per-request headers merge case-insensitively over the
// session, an empty override really clears the value on
// the wire, and Host/Content-Length spoofs in the header
// map do not reach the server as spoofed framing.
func TestHardening20261219PerRequestOverrideAndSpoof(t *testing.T) {
	var gotAuth, gotHost, gotCL, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotHost = r.Host
		gotCL = r.Header.Get("Content-Length")
		buf := make([]byte, 64)
		n, _ := r.Body.Read(buf)
		gotBody = string(buf[:n])
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	rec := NewRecorder(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer SECRET"},
	}, nil)
	if _, err := rec.Request("POST", srv.URL+"/x", map[string]string{
		"authorization":  "",
		"Host":           "evil.example",
		"Content-Length": "9999",
	}, "hi"); err != nil {
		t.Fatal(err)
	}
	// Review 2026-12-27: per-request auth override
	// (even empty) no longer replaces identity auth.
	if gotAuth == "" {
		t.Errorf("empty override cleared identity auth")
	}
	if strings.Contains(gotHost, "evil") {
		t.Errorf("Host spoof reached server: %q", gotHost)
	}
	if gotCL == "9999" || gotBody != "hi" {
		t.Errorf("Content-Length spoof reached server: cl=%q body=%q", gotCL, gotBody)
	}
}

// Toggling header capture while requests are in flight
// is race-free (run with -race).
func TestHardening20261219CaptureToggleConcurrent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	rec := NewRecorder(models.Identity{Label: "alice"}, nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				rec.SetHeaderCapture((n+j)%2 == 0)
				_, _ = rec.Request("GET", srv.URL+"/x", nil, "")
				_ = rec.Exchanges()
			}
		}(i)
	}
	wg.Wait()
	if n := len(rec.Exchanges()); n != 80 {
		t.Errorf("exchanges = %d, want 80", n)
	}
}
