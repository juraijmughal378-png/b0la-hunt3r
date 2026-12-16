package recorder

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were the Recorder getters and
// Close, captureHTTPHeaders' empty cases,
// SanitizeHeaders' overflow-drop and record cap,
// parseSetCookie's empty-attribute skip, harHeaders'
// malformed entries, and the load-time rejections for
// malformed header/cookie records in an export.
// One branch stays uncovered by design and is noted
// here, not faked: sessionLikeCookieName's final exact-
// name switch — every name it lists is already caught
// by the segment switch above it.
func TestRecorderGettersAndClose(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	sc := scope.DefaultScope()
	rec := NewRecorder(models.Identity{Label: "alice"}, sc)
	if rec.IdentityLabel() != "alice" {
		t.Fatalf("IdentityLabel = %q", rec.IdentityLabel())
	}
	if rec.HeaderCapture() {
		t.Fatalf("header capture must default off")
	}
	rec.SetHeaderCapture(true)
	if !rec.HeaderCapture() {
		t.Fatalf("header capture must report on after SetHeaderCapture(true)")
	}
	if _, err := rec.Request("GET", srv.URL+"/v1/me", nil, ""); err != nil {
		t.Fatalf("Request: %v", err)
	}
	if len(rec.Exchanges()) != 1 {
		t.Fatalf("exchanges = %d", len(rec.Exchanges()))
	}
	rec.Close() // must not panic; releases idle connections
}

func TestCaptureHTTPHeadersEmptyCases(t *testing.T) {
	// Wave 16 pin correction: captured-but-empty is a
	// non-nil empty slice (judgeable), distinct from
	// nil = not captured, matching SanitizeHeaders.
	if got := captureHTTPHeaders(http.Header{}); got == nil || len(got) != 0 {
		t.Fatalf("empty header = %#v, want non-nil empty", got)
	}
	h := http.Header{"X-Custom": []string{}}
	got := captureHTTPHeaders(h)
	if len(got) != 1 || !got[0].Present {
		t.Fatalf("empty value list = %+v, want one presence-only record", got)
	}
}

func TestSanitizeHeadersOverflowDropsValue(t *testing.T) {
	// Two allowlisted cache-control values whose join
	// would exceed 1024 bytes: the record drops to
	// presence-only rather than storing a cut value.
	raw := []models.HeaderRecord{
		{Name: "cache-control", Present: true, Value: strings.Repeat("a", 600)},
		{Name: "cache-control", Present: true, Value: strings.Repeat("b", 600)},
	}
	got := SanitizeHeaders(raw)
	if len(got) != 1 {
		t.Fatalf("merged = %d records", len(got))
	}
	if got[0].Value != "" {
		t.Fatalf("overflow value must be dropped, got %d bytes", len(got[0].Value))
	}
	if !got[0].Present {
		t.Fatalf("presence must survive the drop")
	}
}

func TestSanitizeHeadersRecordCap(t *testing.T) {
	// 105 distinct header names: the cap keeps 100.
	raw := make([]models.HeaderRecord, 0, 105)
	for i := 0; i < 105; i++ {
		raw = append(raw, models.HeaderRecord{Name: "x-header-" + string(rune('a'+i%26)) + "-" + string(rune('0'+i/26)) + "-" + string(rune('0'+i/100)), Present: true})
	}
	got := SanitizeHeaders(raw)
	if len(got) > 100 {
		t.Fatalf("records = %d, want at most 100", len(got))
	}
}

func TestParseSetCookieEmptyAttribute(t *testing.T) {
	flags := parseSetCookie("sid=x; ; Secure; HttpOnly")
	if !flags.Secure || !flags.HTTPOnly {
		t.Fatalf("flags = %+v", flags)
	}
	if !flags.SessionLike {
		t.Fatalf("sid must be session-like")
	}
	// SameSite without a value is the "invalid" category.
	flags = parseSetCookie("sid=x; SameSite")
	if flags.SameSite != "invalid" {
		t.Fatalf("bare SameSite = %q, want invalid", flags.SameSite)
	}
	// A planted secret as SameSite text becomes "invalid".
	flags = parseSetCookie("sid=x; SameSite=sekrit-value")
	if flags.SameSite != "invalid" {
		t.Fatalf("planted SameSite = %q, want invalid", flags.SameSite)
	}
}

func TestHarHeadersMalformed(t *testing.T) {
	if got := harHeaders("not a list"); got != nil {
		t.Fatalf("non-list = %v", got)
	}
	got := harHeaders([]any{"not a map", map[string]any{"name": "", "value": "x"}, map[string]any{"name": "content-type", "value": "application/json"}})
	if len(got) != 1 || got[0].Name != "content-type" {
		t.Fatalf("malformed entries must be skipped: %+v", got)
	}
}

func TestLoadExchangesRejectsMalformedHeaderRecords(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0644); err != nil {
			t.Fatalf("write: %v", err)
		}
		return p
	}
	base := func(headers string) string {
		return `[{"identity_label": "alice", "method": "GET", "url": "https://api.example.test/v1/me", "status": 200, "request_body": "", "response_body": "{}", "request_headers": ` + headers + `}]`
	}
	cases := map[string]string{
		"headers not a list":      base(`"nope"`),
		"header entry not a map":  base(`["nope"]`),
		"header entry no name":    base(`[{"present": true}]`),
		"cookie list not a list":  base(`[{"name": "set-cookie", "present": true, "cookies": "nope"}]`),
		"cookie entry not a map":  base(`[{"name": "set-cookie", "present": true, "cookies": ["nope"]}]`),
		"cookie bool not a bool":  base(`[{"name": "set-cookie", "present": true, "cookies": [{"secure": "yes"}]}]`),
		"cookie samesite not str": base(`[{"name": "set-cookie", "present": true, "cookies": [{"samesite": 5}]}]`),
	}
	for name, body := range cases {
		if _, err := LoadExchanges(write("bad.json", body)); err == nil {
			t.Errorf("%s: LoadExchanges must reject", name)
		}
	}
	// A well-formed header record loads fine.
	good := base(`[{"name": "content-type", "present": true, "value": "application/json"}]`)
	ex, err := LoadExchanges(write("good.json", good))
	if err != nil {
		t.Fatalf("good record: %v", err)
	}
	if len(ex) != 1 || len(ex[0].RequestHeaders) != 1 {
		t.Fatalf("good record = %+v", ex)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were Request's NewRequest,
// client.Do and body-read errors, LoadHarWithHeaders'
// read/decode/shape errors and its base64 error, and
// harEntryToExchange's skip for missing method/URL/
// status. DumpExchanges' encode error stays uncovered
// by design: encoding a plain struct of strings and
// ints cannot fail, so there is no honest way to
// trigger it.
type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

type errorBody struct{}

func (errorBody) Read([]byte) (int, error) { return 0, errTestRead }

var errTestRead = errors.New("test read failure")

type errorBodyTransport struct{}

func (errorBodyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
		Body:       io.NopCloser(errorBody{}),
		Request:    req,
	}, nil
}

func TestRequestTransportErrors(t *testing.T) {
	// NewRequest rejects a method with a control char.
	r := NewRecorder(alice, scope.DefaultScope())
	if _, err := r.Request("GE\x7fT", "http://127.0.0.1:8888/x", nil, ""); err == nil {
		t.Fatalf("bad method must be rejected")
	}
	// client.Do error surfaces.
	r = NewRecorderWithClient(alice, scope.DefaultScope(), &http.Client{Transport: failingTransport{err: errors.New("dial failed")}})
	if _, err := r.Request("GET", "http://127.0.0.1:8888/x", nil, ""); err == nil || !strings.Contains(err.Error(), "dial failed") {
		t.Fatalf("client error = %v", err)
	}
	// A body that fails on read surfaces.
	r = NewRecorderWithClient(alice, scope.DefaultScope(), &http.Client{Transport: errorBodyTransport{}})
	if _, err := r.Request("GET", "http://127.0.0.1:8888/x", nil, ""); err == nil || !strings.Contains(err.Error(), "test read failure") {
		t.Fatalf("read error = %v", err)
	}
}

func TestLoadHarWithHeadersErrors(t *testing.T) {
	dir := t.TempDir()
	// Missing file.
	if _, err := LoadHarWithHeaders(filepath.Join(dir, "nope.har"), "alice", false); err == nil {
		t.Fatalf("missing file must error")
	}
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// Invalid JSON.
	if _, err := LoadHarWithHeaders(write("bad.json", "{not json"), "alice", false); err == nil {
		t.Fatalf("invalid JSON must error")
	}
	// JSON that is not an object.
	if _, err := LoadHarWithHeaders(write("arr.json", `[1, 2]`), "alice", false); err == nil {
		t.Fatalf("non-object doc must error")
	}
	// log that is not a map.
	if _, err := LoadHarWithHeaders(write("log.json", `{"log": "x"}`), "alice", false); err == nil {
		t.Fatalf("non-map log must error")
	}
	// entries that are not a list.
	if _, err := LoadHarWithHeaders(write("entries.json", `{"log": {"entries": {}}}`), "alice", false); err == nil {
		t.Fatalf("non-list entries must error")
	}
	// Undecodable base64 response body.
	har := `{"log": {"entries": [{"request": {"method": "GET", "url": "http://127.0.0.1:8888/x"}, "response": {"status": 200, "content": {"text": "!!!", "encoding": "base64"}}}]}}`
	if _, err := LoadHarWithHeaders(write("b64.har", har), "alice", false); err == nil {
		t.Fatalf("undecodable base64 must error")
	}
	// Entries missing method/URL/status are skipped,
	// not errors.
	har = `{"log": {"entries": [
		{"request": {"url": "http://127.0.0.1:8888/x"}, "response": {"status": 200}},
		{"request": {"method": "GET"}, "response": {"status": 200}},
		{"request": {"method": "GET", "url": "http://127.0.0.1:8888/x"}, "response": {}},
		{"request": {"method": "GET", "url": "http://127.0.0.1:8888/x"}, "response": {"status": 200}}
	]}}`
	ex, err := LoadHarWithHeaders(write("skip.har", har), "alice", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ex) != 1 || ex[0].URL != "http://127.0.0.1:8888/x" {
		t.Fatalf("exchanges = %+v, want only the complete entry", ex)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// reachable branches were SanitizeHeaders' all-dropped
// return and LoadHarWithHeaders' non-object entry skip.
// Two branches stay uncovered by design and are noted
// here, not faked: DumpExchanges' encode error (a
// plain struct of strings/ints cannot fail to encode)
// and sessionLikeCookieName's final exact-name switch
// (every name it lists is already caught by the
// marker/segment checks above it).
func TestSanitizeHeadersAllDropped(t *testing.T) {
	if got := SanitizeHeaders([]models.HeaderRecord{
		{Name: "", Value: "x"},
		{Name: "bad name", Value: "x"},
	}); got != nil {
		t.Fatalf("all-dropped = %+v, want nil", got)
	}
	if got := SanitizeHeaders(nil); got != nil {
		t.Fatalf("empty input = %+v, want nil", got)
	}
}

func TestLoadHarNonObjectEntry(t *testing.T) {
	dir := t.TempDir()
	har := `{"log": {"entries": [
		"not-an-object",
		{"request": {"method": "GET", "url": "http://127.0.0.1:8888/x"}, "response": {"status": 200}}
	]}}`
	path := filepath.Join(dir, "mixed.har")
	if err := os.WriteFile(path, []byte(har), 0o644); err != nil {
		t.Fatal(err)
	}
	ex, err := LoadHarWithHeaders(path, "alice", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ex) != 1 || ex[0].URL != "http://127.0.0.1:8888/x" {
		t.Fatalf("exchanges = %+v, want only the object entry", ex)
	}
}
