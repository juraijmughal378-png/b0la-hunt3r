package recorder

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Lane J 2026-12-25: a caller-supplied transport kept
// its Proxy (and a nil Transport fell back to the
// environment proxy), routing the identity's auth
// outside the allowlist; unknown verbs (TRACE, CONNECT,
// PURGE, custom) went on the wire. Both are closed;
// the known write verbs remain the operator's explicit
// seeding/probe call.
func TestLaneJRecorderDirectTransportAndKnownVerbsOnly(t *testing.T) {
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{
		"Authorization": "Bearer alicesecret123"}}
	proxyURL, _ := url.Parse("http://127.0.0.1:9")
	rec := NewRecorderWithClient(alice, scope.NewScope("127.0.0.1"),
		&http.Client{Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL)}})
	if tr, ok := rec.client.Transport.(*http.Transport); !ok ||
		tr.Proxy != nil {
		t.Errorf("caller proxy retained: %#v", rec.client.Transport)
	}
	recNil := NewRecorderWithClient(alice,
		scope.NewScope("127.0.0.1"), &http.Client{})
	if tr, ok := recNil.client.Transport.(*http.Transport); !ok ||
		tr.Proxy != nil {
		t.Errorf("nil transport not made direct: %#v",
			recNil.client.Transport)
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			fmt.Fprint(w, "ok")
		}))
	defer srv.Close()
	live := NewRecorder(alice, scope.NewScope("127.0.0.1"))
	for _, method := range []string{
		"TRACE", "CONNECT", "PURGE", "FROBNICATE",
	} {
		before := hits.Load()
		if _, err := live.Request(method, srv.URL+"/api",
			nil, ""); err == nil {
			t.Errorf("%s sent, want refusal", method)
		}
		if hits.Load() != before {
			t.Errorf("%s reached the server", method)
		}
	}
	for _, method := range []string{
		"GET", "QUERY", "POST", "PUT", "PATCH", "DELETE",
	} {
		if _, err := live.Request(method, srv.URL+"/api",
			nil, ""); err != nil {
			t.Errorf("%s (operator call) refused: %v", method, err)
		}
	}
	// Redirect out of scope is recorded, never chased.
	redir := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://localhost:9/evil")
			w.WriteHeader(http.StatusFound)
		}))
	defer redir.Close()
	ex, err := live.Request("GET", redir.URL+"/seed", nil, "")
	if err != nil || ex.Status != http.StatusFound {
		t.Errorf("out-of-scope redirect: status=%d err=%v",
			ex.Status, err)
	}
}

// Lane J 2026-12-25: export leaked pass/pin/magic_link/
// verification_code/reset_code body values and the OAuth
// code (plus pass/pin) in recorded URLs, and an
// allowlisted header value could carry pin= verbatim.
func TestLaneJExportRedactsPassPinMagicAndURLCode(t *testing.T) {
	body := `{"pass":"SECRETVAL123","pin":"123456",` +
		`"magic_link":"SECRETVAL123",` +
		`"verification_code":"SECRETVAL123",` +
		`"reset_code":"SECRETVAL123","code":"US",` +
		`"pinned":true,"author":"alice"}`
	path := filepath.Join(t.TempDir(), "out.json")
	err := DumpExchanges([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "http://127.0.0.1/cb?code=SECRETVAL123" +
			"&pin=123456&pass=SECRETVAL123&view=full",
		RequestBody:  body,
		ResponseBody: body,
		RequestHeaders: []models.HeaderRecord{{
			Name: "Content-Type", Present: true,
			Value: "application/json; pin=123456",
		}},
	}}, path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "SECRETVAL123") ||
		strings.Contains(string(raw), "123456") {
		t.Errorf("export leaks credential values:\n%s", raw)
	}
	// Evidence that is not a credential survives: a bare
	// body "code" (status/country), a boolean pin-shaped
	// flag, and ordinary fields.
	for _, keep := range []string{
		`\"code\":\"US\"`, `\"pinned\":true`,
		`\"author\":\"alice\"`, "view=full",
	} {
		if !strings.Contains(string(raw), keep) {
			t.Errorf("export lost %s:\n%s", keep, raw)
		}
	}
	// Text (non-JSON) bodies get the same shapes.
	if got := scrubBodyForExport(
		"user=alice&pass=SECRETVAL123&pin=123456"); strings.Contains(
		got, "SECRETVAL123") || strings.Contains(got, "123456") {
		t.Errorf("form body leak: %s", got)
	}
}
