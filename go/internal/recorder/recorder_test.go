package recorder

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Mirrors tests/test_recorder.py case for case; the httptest server
// stands in for httpx's MockTransport.

var alice = models.Identity{
	Label:       "alice",
	AuthHeaders: map[string]string{"Authorization": "Bearer token-a"},
	Cookies:     map[string]string{"session": "cookie-a"},
}

var bob = models.Identity{
	Label:       "bob",
	AuthHeaders: map[string]string{"Authorization": "Bearer token-b"},
}

// okServer records every request it sees and answers 200 with a
// fixed JSON body.
func okServer(seen *[]*http.Request) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		*seen = append(*seen, r)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok": true}`))
	}))
}

func newRecorder(t *testing.T, identity models.Identity) *Recorder {
	t.Helper()
	return NewRecorder(identity, scope.DefaultScope())
}

func TestRequestRecordsExchangeWithIdentityLabel(t *testing.T) {
	var seen []*http.Request
	server := okServer(&seen)
	defer server.Close()
	recorder := newRecorder(t, alice)
	exchange, err := recorder.Request("GET", server.URL+"/rest/products", nil, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exchange.IdentityLabel != "alice" {
		t.Fatalf("identity_label = %q, want alice", exchange.IdentityLabel)
	}
	if exchange.Method != "GET" || exchange.URL != server.URL+"/rest/products" {
		t.Fatalf("exchange = %+v", exchange)
	}
	if exchange.Status != 200 {
		t.Fatalf("status = %d, want 200", exchange.Status)
	}
	if exchange.RequestBody != "" {
		t.Fatalf("request_body = %q, want empty", exchange.RequestBody)
	}
	if exchange.ResponseBody != `{"ok": true}` {
		t.Fatalf("response_body = %q", exchange.ResponseBody)
	}
	if got := recorder.Exchanges(); !reflect.DeepEqual(got, []models.Exchange{exchange}) {
		t.Fatalf("exchanges = %+v, want [%+v]", got, exchange)
	}
}

func TestRequestSendsIdentityAuthMaterial(t *testing.T) {
	var seen []*http.Request
	server := okServer(&seen)
	defer server.Close()
	recorder := newRecorder(t, alice)
	if _, err := recorder.Request("GET", server.URL+"/api", nil, ""); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(seen) != 1 {
		t.Fatalf("seen %d requests, want 1", len(seen))
	}
	if got := seen[0].Header.Get("Authorization"); got != "Bearer token-a" {
		t.Fatalf("Authorization = %q, want Bearer token-a", got)
	}
	if got := seen[0].Header.Get("Cookie"); !strings.Contains(got, "session=cookie-a") {
		t.Fatalf("Cookie = %q, want it to contain session=cookie-a", got)
	}
}

func TestPerRequestHeadersMergeOverSession(t *testing.T) {
	var seen []*http.Request
	server := okServer(&seen)
	defer server.Close()
	recorder := newRecorder(t, alice)
	_, err := recorder.Request("POST", server.URL+"/identity/api",
		map[string]string{"Authorization": "Bearer override-token", "X-Extra": "1"}, `{"a": 1}`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Review 2026-12-27: per-request headers no longer
	// override identity auth.
	if got := seen[0].Header.Get("Authorization"); got != alice.AuthHeaders["Authorization"] {
		t.Fatalf("Authorization = %q, want identity credential", got)
	}
	if got := seen[0].Header.Get("X-Extra"); got != "1" {
		t.Fatalf("X-Extra = %q, want 1", got)
	}
	if got := recorder.Exchanges()[0].RequestBody; got != `{"a": 1}` {
		t.Fatalf("request_body = %q", got)
	}
}

func TestOutOfScopeRaisesBeforeAnyTraffic(t *testing.T) {
	var seen []*http.Request
	server := okServer(&seen)
	defer server.Close()
	recorder := newRecorder(t, alice)
	_, err := recorder.Request("GET", "https://example.com/api", nil, "")
	var oos *scope.OutOfScopeError
	if !errors.As(err, &oos) {
		t.Fatalf("got %v, want *OutOfScopeError", err)
	}
	if len(seen) != 0 {
		t.Fatalf("server saw %d requests, want 0", len(seen))
	}
	if len(recorder.Exchanges()) != 0 {
		t.Fatalf("exchanges = %v, want empty", recorder.Exchanges())
	}
}

func TestExchangesReturnsACopy(t *testing.T) {
	var seen []*http.Request
	server := okServer(&seen)
	defer server.Close()
	recorder := newRecorder(t, alice)
	if _, err := recorder.Request("GET", server.URL+"/a", nil, ""); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	snapshot := recorder.Exchanges()
	if len(snapshot) != 1 {
		t.Fatalf("len(snapshot) = %d, want 1", len(snapshot))
	}
	snapshot[0] = models.Exchange{}
	if got := recorder.Exchanges(); len(got) != 1 || got[0].IdentityLabel != "alice" {
		t.Fatalf("mutating the snapshot leaked into the recorder: %v", got)
	}
}

func TestRecordersDoNotShareExchanges(t *testing.T) {
	var seen []*http.Request
	server := okServer(&seen)
	defer server.Close()
	aliceRecorder := newRecorder(t, alice)
	bobRecorder := newRecorder(t, bob)
	if _, err := aliceRecorder.Request("GET", server.URL+"/a", nil, ""); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	labels := []string{}
	for _, e := range aliceRecorder.Exchanges() {
		labels = append(labels, e.IdentityLabel)
	}
	if !reflect.DeepEqual(labels, []string{"alice"}) {
		t.Fatalf("alice labels = %v, want [alice]", labels)
	}
	if len(bobRecorder.Exchanges()) != 0 {
		t.Fatalf("bob exchanges = %v, want empty", bobRecorder.Exchanges())
	}
}

func TestExportExcludesAuthMaterialAndRoundTrips(t *testing.T) {
	var seen []*http.Request
	server := okServer(&seen)
	defer server.Close()
	recorder := newRecorder(t, alice)
	if _, err := recorder.Request("GET", server.URL+"/a", nil, "ping"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := recorder.Request("POST", server.URL+"/b", nil, ""); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	path := filepath.Join(t.TempDir(), "recording.json")
	if err := recorder.Export(path); err != nil {
		t.Fatalf("export failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read export failed: %v", err)
	}
	for _, secret := range []string{"token-a", "cookie-a", "Authorization"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("export contains %q", secret)
		}
	}
	var records []map[string]any
	if err := json.Unmarshal(raw, &records); err != nil {
		t.Fatalf("export is not JSON: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("len(records) = %d, want 2", len(records))
	}
	for _, r := range records {
		if r["identity_label"] != "alice" {
			t.Fatalf("record identity_label = %v, want alice", r["identity_label"])
		}
		wantKeys := map[string]bool{
			"identity_label": true, "method": true, "url": true,
			"status": true, "request_body": true, "response_body": true,
		}
		if len(r) != len(wantKeys) {
			t.Fatalf("record keys = %v, want exactly %v", r, wantKeys)
		}
		for k := range r {
			if !wantKeys[k] {
				t.Fatalf("unexpected record key %q", k)
			}
		}
	}
	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if !reflect.DeepEqual(loaded, recorder.Exchanges()) {
		t.Fatalf("loaded = %+v, want %+v", loaded, recorder.Exchanges())
	}
}

func TestLoadExchangesRejectsMalformedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte(`{"not": "a list"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadExchanges(path); err == nil {
		t.Fatal("expected an error for a non-list export")
	}
}

func harDoc(entries []map[string]any) map[string]any {
	return map[string]any{"log": map[string]any{
		"version": "1.2",
		"creator": map[string]any{"name": "test"},
		"entries": entries,
	}}
}

func harEntry(method, url string, status int, postText, respText, encoding string, headers []map[string]any) map[string]any {
	entry := map[string]any{
		"request": map[string]any{
			"method": method, "url": url, "headers": headers,
		},
		"response": map[string]any{
			"status": status,
			"content": map[string]any{
				"text": respText, "mimeType": "application/json",
			},
		},
	}
	if postText != "" {
		entry["request"].(map[string]any)["postData"] = map[string]any{
			"mimeType": "application/json", "text": postText,
		}
	}
	if encoding != "" {
		entry["response"].(map[string]any)["content"].(map[string]any)["encoding"] = encoding
	}
	return entry
}

func writeHar(t *testing.T, doc map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cap.har")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadHarConvertsEntriesWithCallerLabel(t *testing.T) {
	path := writeHar(t, harDoc([]map[string]any{
		harEntry("GET", "http://127.0.0.1:8888/api/things/1", 200, "", `{"id": 1}`, "", nil),
		harEntry("POST", "http://127.0.0.1:8888/api/things", 201, `{"name": "x"}`, `{"id": 2}`, "", nil),
	}))
	exchanges, err := LoadHar(path, "alice")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(exchanges) != 2 {
		t.Fatalf("len = %d, want 2", len(exchanges))
	}
	for _, e := range exchanges {
		if e.IdentityLabel != "alice" {
			t.Fatalf("identity_label = %q, want alice", e.IdentityLabel)
		}
	}
	if exchanges[0].Method != "GET" || exchanges[0].Status != 200 || exchanges[0].ResponseBody != `{"id": 1}` {
		t.Fatalf("first exchange = %+v", exchanges[0])
	}
	if exchanges[1].RequestBody != `{"name": "x"}` || exchanges[1].Status != 201 {
		t.Fatalf("second exchange = %+v", exchanges[1])
	}
}

func TestLoadHarDecodesBase64ResponseBodies(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte(`{"id": 7}`))
	path := writeHar(t, harDoc([]map[string]any{
		harEntry("GET", "http://127.0.0.1:8888/api/things/1", 200, "", encoded, "base64", nil),
	}))
	exchanges, err := LoadHar(path, "bob")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(exchanges) != 1 {
		t.Fatalf("len = %d, want 1", len(exchanges))
	}
	if exchanges[0].ResponseBody != `{"id": 7}` {
		t.Fatalf("response_body = %q, want {\"id\": 7}", exchanges[0].ResponseBody)
	}
}

func TestLoadHarDropsCaptureHeadersAndCookies(t *testing.T) {
	secret := "Bearer SECRET-TOKEN"
	entry := harEntry("GET", "http://127.0.0.1:8888/api/things/1", 200, "", `{"id": 1}`, "",
		[]map[string]any{{"name": "Authorization", "value": secret}})
	entry["request"].(map[string]any)["cookies"] = []map[string]any{
		{"name": "session", "value": "SECRET-COOKIE"},
	}
	path := writeHar(t, harDoc([]map[string]any{entry}))
	exchanges, err := LoadHar(path, "alice")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := filepath.Join(t.TempDir(), "export.json")
	if err := DumpExchanges(exchanges, out); err != nil {
		t.Fatalf("dump failed: %v", err)
	}
	written, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), "SECRET-TOKEN") {
		t.Fatal("export contains SECRET-TOKEN")
	}
	if strings.Contains(string(written), "SECRET-COOKIE") {
		t.Fatal("export contains SECRET-COOKIE")
	}
	loaded, err := LoadExchanges(out)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if !reflect.DeepEqual(loaded, exchanges) {
		t.Fatalf("loaded = %+v, want %+v", loaded, exchanges)
	}
}

func TestLoadHarSkipsMalformedEntries(t *testing.T) {
	doc := harDoc([]map[string]any{
		{"request": map[string]any{"method": "GET"}}, // no url, no response
		{"response": map[string]any{"status": 200}},  // no request
		harEntry("GET", "http://127.0.0.1:8888/api/things/1", 200, "", `{"id": 1}`, "", nil),
	})
	path := writeHar(t, doc)
	exchanges, err := LoadHar(path, "alice")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(exchanges) != 1 {
		t.Fatalf("len = %d, want 1", len(exchanges))
	}
}

func TestLoadHarRejectsNonHarFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not.har")
	if err := os.WriteFile(path, []byte(`[{"identity_label": "alice"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHar(path, "alice"); err == nil {
		t.Fatal("expected an error for a non-HAR file")
	}
}
