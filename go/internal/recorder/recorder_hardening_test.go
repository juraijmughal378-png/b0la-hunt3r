package recorder

// Hardening wave 16 (2026-12-16): adversarial FP/TP,
// boundary, unicode and huge-input cases. Every
// behaviour change was confirmed failing first.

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
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// A hostile endpoint cannot exhaust memory: an oversized
// response is refused, not recorded whole. Concurrent
// requests on one recorder are race-free, and the
// returned slice is a deep-enough copy that mutating it
// cannot rewrite the recording.
func TestHardeningOversizedConcurrentAndCopy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/huge" {
			fmt.Fprint(w, strings.Repeat("x", (4<<20)+1))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	rec := NewRecorder(models.Identity{Label: "alice"}, scope.DefaultScope())
	rec.SetHeaderCapture(true)
	if _, err := rec.Request("GET", srv.URL+"/huge", nil, ""); err == nil {
		t.Error("oversized response recorded without error")
	}
	if n := len(rec.Exchanges()); n != 0 {
		t.Errorf("oversized response left %d exchanges, want 0", n)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = rec.Request("GET", srv.URL+"/ok", nil, "")
		}()
	}
	wg.Wait()
	got := rec.Exchanges()
	if len(got) != 16 {
		t.Fatalf("concurrent exchanges = %d, want 16", len(got))
	}
	for i := range got[0].ResponseHeaders {
		got[0].ResponseHeaders[i].Value = "tampered"
	}
	for _, h := range rec.Exchanges()[0].ResponseHeaders {
		if h.Value == "tampered" {
			t.Fatal("Exchanges() shares header slices with the recording")
		}
	}
}

// Foreign files: trailing garbage after the JSON value,
// nonsense statuses and empty method/URL are rejected,
// not silently imported; HAR base64 tolerates the
// whitespace/case real exporters emit and form params
// without a text body still import.
func TestHardeningForeignFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := `[{"identity_label":"alice","method":"GET","url":"https://lab.example/x","status":200,"request_body":"","response_body":""}]`
	if _, err := LoadExchanges(write("trailing.json", good+" GARBAGE")); err == nil {
		t.Error("trailing garbage after exchange list accepted")
	}
	bad := strings.Replace(good, `"status":200`, `"status":9999`, 1)
	if _, err := LoadExchanges(write("status.json", bad)); err == nil {
		t.Error("status 9999 accepted")
	}
	bad = strings.Replace(good, `"method":"GET"`, `"method":""`, 1)
	if _, err := LoadExchanges(write("method.json", bad)); err == nil {
		t.Error("empty method accepted")
	}
	har := `{"log":{"entries":[{"request":{"method":"POST","url":"https://lab.example/x",` +
		`"postData":{"params":[{"name":"id","value":"42"},{"name":"q","value":"a b"}]}},` +
		`"response":{"status":200,"content":{"text":"aGVs\nbG8=","encoding":"Base64"}}}]}}`
	exs, err := LoadHar(write("x.har", har), "alice")
	if err != nil || len(exs) != 1 {
		t.Fatalf("LoadHar = %v, %v", exs, err)
	}
	if exs[0].ResponseBody != "hello" {
		t.Errorf("HAR base64 body = %q, want hello", exs[0].ResponseBody)
	}
	if !strings.Contains(exs[0].RequestBody, "id=42") || !strings.Contains(exs[0].RequestBody, "q=a+b") {
		t.Errorf("HAR form params body = %q", exs[0].RequestBody)
	}
	if _, err := LoadHar(write("trailing.har", har+" {}"), "alice"); err == nil {
		t.Error("trailing garbage after HAR accepted")
	}
}

// Sanitisation contract: a not-present record carries no
// value/flags, an overflowing duplicate join stays
// presence-only (a third value must not resurrect a
// partial policy), and junk headers cannot push the
// security-policy headers past the record cap.
func TestHardeningSanitizeContract(t *testing.T) {
	out := SanitizeHeaders([]models.HeaderRecord{
		{Name: "Cache-Control", Present: false, Value: "no-store"},
		{Name: "Set-Cookie", Present: false, Cookies: []models.CookieFlags{{Secure: true}}},
	})
	for _, h := range out {
		if h.Value != "" || len(h.Cookies) != 0 {
			t.Errorf("not-present record kept payload: %+v", h)
		}
	}
	big := strings.Repeat("a", 600)
	out = SanitizeHeaders([]models.HeaderRecord{
		{Name: "Cache-Control", Present: true, Value: big},
		{Name: "Cache-Control", Present: true, Value: big},
		{Name: "Cache-Control", Present: true, Value: "no-store"},
	})
	if len(out) != 1 || out[0].Value != "" {
		t.Errorf("overflowed join resurrected partial policy: %+v", out)
	}
	junk := make([]models.HeaderRecord, 0, 200)
	for i := 0; i < 150; i++ {
		junk = append(junk, models.HeaderRecord{Name: fmt.Sprintf("a-junk-%03d", i), Present: true})
	}
	junk = append(junk,
		models.HeaderRecord{Name: "X-Frame-Options", Present: true, Value: "DENY"},
		models.HeaderRecord{Name: "Set-Cookie", Present: true, Cookies: []models.CookieFlags{{Secure: true}}})
	out = SanitizeHeaders(junk)
	found := map[string]bool{}
	for _, h := range out {
		found[h.Name] = true
	}
	if !found["x-frame-options"] || !found["set-cookie"] {
		t.Errorf("junk headers pushed policy headers past cap: %v", found)
	}
	if len(out) > maxHeaderRecords {
		t.Errorf("sanitised %d records, cap %d", len(out), maxHeaderRecords)
	}
}

// Nil scope/client are construction errors handled
// safely, not panics on first use; captured-but-empty
// headers stay distinguishable from not-captured.
func TestHardeningNilAndCapturedEmpty(t *testing.T) {
	rec := NewRecorderWithClient(models.Identity{Label: "alice"}, nil, nil)
	if _, err := rec.Request("GET", "http://127.0.0.1:1/x", nil, ""); err == nil {
		t.Error("nil-scope request succeeded")
	}
	if got := captureHTTPHeaders(http.Header{}); got == nil {
		t.Error("captured-empty headers collapsed to nil (not captured)")
	}
}
