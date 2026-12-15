package recorder

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Round-trip contract for DumpExchanges/LoadExchanges: an export
// must reload into exactly the exchanges that were dumped (the
// replay/oracle path depends on bodies and labels surviving
// byte-for-byte), while auth-shaped header values must never
// reach the file at all.

func roundTripDump(t *testing.T, exchanges []models.Exchange) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "recording.json")
	if err := DumpExchanges(exchanges, path); err != nil {
		t.Fatalf("DumpExchanges failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read export failed: %v", err)
	}
	return path, raw
}

func TestDumpLoadRoundTripPreservesExchangeFields(t *testing.T) {
	want := []models.Exchange{
		{
			IdentityLabel: "alice",
			Method:        "GET",
			URL:           "https://lab.example.test/api/notes/42?view=full&lang=en%20US",
			Status:        200,
			RequestBody:   "",
			ResponseBody:  `{"id":42,"title":"alice private note"}`,
		},
		{
			IdentityLabel: "bob",
			Method:        "POST",
			URL:           "https://lab.example.test/api/notes",
			Status:        201,
			RequestBody:   "{\"title\":\"line one\\nline two\\t\\\"quoted\\\" <tag> & amp\"}",
			ResponseBody:  "created — ünïcode ✓\nsecond line",
		},
		{
			IdentityLabel: "alice",
			Method:        "DELETE",
			URL:           "https://lab.example.test/api/notes/42",
			Status:        404,
			RequestBody:   "reason=cleanup",
			ResponseBody:  "",
		},
		{
			IdentityLabel: "carol",
			Method:        "PUT",
			URL:           "https://lab.example.test/api/profile",
			Status:        500,
			RequestBody:   `{"display_name":"Carol"}`,
			ResponseBody:  `{"error":"internal"}`,
		},
	}

	path, raw := roundTripDump(t, want)
	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatalf("LoadExchanges failed: %v", err)
	}
	if len(loaded) != len(want) {
		t.Fatalf("loaded %d exchanges, want %d", len(loaded), len(want))
	}
	for i := range want {
		got := loaded[i]
		if got.IdentityLabel != want[i].IdentityLabel ||
			got.Method != want[i].Method ||
			got.URL != want[i].URL ||
			got.Status != want[i].Status ||
			got.RequestBody != want[i].RequestBody ||
			got.ResponseBody != want[i].ResponseBody {
			t.Errorf("exchange %d = %+v, want %+v", i, got, want[i])
		}
	}
	if !reflect.DeepEqual(loaded, want) {
		t.Fatalf("loaded = %+v, want %+v", loaded, want)
	}

	// Re-exporting the loaded recording is byte-stable, so a
	// recording can be passed through load/dump cycles (e.g.
	// filtering before replay) without drifting.
	_, rawAgain := roundTripDump(t, loaded)
	if !bytes.Equal(raw, rawAgain) {
		t.Fatalf("re-export differs:\nfirst:\n%s\nsecond:\n%s", raw, rawAgain)
	}
}

func TestDumpLoadRoundTripEmptyRecording(t *testing.T) {
	for name, in := range map[string][]models.Exchange{
		"nil":   nil,
		"empty": {},
	} {
		t.Run(name, func(t *testing.T) {
			path, _ := roundTripDump(t, in)
			loaded, err := LoadExchanges(path)
			if err != nil {
				t.Fatalf("LoadExchanges failed: %v", err)
			}
			if len(loaded) != 0 {
				t.Fatalf("loaded %d exchanges, want 0", len(loaded))
			}
		})
	}
}

func TestDumpExchangesNeverExportsAuthHeaderValues(t *testing.T) {
	// Hand-built exchanges (not captured ones): the export
	// boundary must re-sanitise, so even a caller that puts
	// secret values on header records cannot leak them into
	// the file.
	secrets := []string{
		"Bearer rt-secret-token-9f27",
		"rt-secret-token-9f27",
		"session=rt-secret-cookie-41d8",
		"rt-secret-cookie-41d8",
		"rt-secret-apikey-77aa",
		"rt-secret-setcookie-03bc",
	}
	exchanges := []models.Exchange{{
		IdentityLabel: "alice",
		Method:        "GET",
		URL:           "https://lab.example.test/api/me",
		Status:        200,
		ResponseBody:  `{"id":1}`,
		RequestHeaders: []models.HeaderRecord{
			{Name: "Authorization", Present: true, Value: "Bearer rt-secret-token-9f27"},
			{Name: "AUTHORIZATION", Present: true, Value: "Bearer rt-secret-token-9f27"},
			{Name: "Cookie", Present: true, Value: "session=rt-secret-cookie-41d8"},
			{Name: "X-Api-Key", Present: true, Value: "rt-secret-apikey-77aa"},
		},
		ResponseHeaders: []models.HeaderRecord{
			{Name: "Set-Cookie", Present: true, Value: "session=rt-secret-setcookie-03bc; HttpOnly"},
			{Name: "X-Frame-Options", Present: true, Value: "DENY"},
		},
	}}

	path, raw := roundTripDump(t, exchanges)
	for _, secret := range secrets {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("export file contains auth value %q:\n%s", secret, raw)
		}
	}

	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatalf("LoadExchanges failed: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("loaded %d exchanges, want 1", len(loaded))
	}
	for _, headers := range [][]models.HeaderRecord{
		loaded[0].RequestHeaders, loaded[0].ResponseHeaders,
	} {
		for _, h := range headers {
			switch h.Name {
			case "authorization", "cookie", "set-cookie", "x-api-key":
				if !h.Present {
					t.Errorf("header %q lost its presence record", h.Name)
				}
				if h.Value != "" {
					t.Errorf("header %q reloaded with value %q, want empty", h.Name, h.Value)
				}
			}
		}
	}
	// Allowlisted policy values still round-trip: the rule is
	// about auth material, not about headers in general.
	if v, ok := models.HeaderValue(loaded[0].ResponseHeaders, "x-frame-options"); !ok || v != "DENY" {
		t.Errorf("x-frame-options = %q, %v; want DENY, true", v, ok)
	}
}

func TestDumpLoadRoundTripPreservesCanaryMarker(t *testing.T) {
	// The deterministic oracle confirms a cross-identity leak
	// by finding the canary marker in a replayed response
	// body, so the marker must survive export/load exactly —
	// redaction applies to auth headers, never to bodies.
	const marker = "CANARY-b0la-7f3a9c-alice-private-note"
	body := `{"id":42,"owner":"alice","note":"` + marker + `"}`
	exchanges := []models.Exchange{{
		IdentityLabel: "bob",
		Method:        "GET",
		URL:           "https://lab.example.test/api/notes/42",
		Status:        200,
		ResponseBody:  body,
	}}

	path, raw := roundTripDump(t, exchanges)
	if !bytes.Contains(raw, []byte(marker)) {
		t.Fatalf("export file lost the canary marker:\n%s", raw)
	}
	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatalf("LoadExchanges failed: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("loaded %d exchanges, want 1", len(loaded))
	}
	if loaded[0].ResponseBody != body {
		t.Fatalf("response body = %q, want %q", loaded[0].ResponseBody, body)
	}
	if !strings.Contains(loaded[0].ResponseBody, marker) {
		t.Fatalf("loaded body lost the canary marker: %q", loaded[0].ResponseBody)
	}
}

func TestLoadExchangesMalformedExportErrorsCleanly(t *testing.T) {
	valid := `{"identity_label":"alice","method":"GET","url":"https://lab.example.test/","status":200,"request_body":"","response_body":"ok"}`
	cases := map[string]string{
		"empty file":         ``,
		"whitespace only":    "  \n",
		"truncated list":     `[{"identity_label":"alice",`,
		"not json":           `recording`,
		"top-level object":   valid,
		"top-level null":     `null`,
		"top-level string":   `"alice"`,
		"entry not object":   `[42]`,
		"missing field":      `[{"identity_label":"alice","method":"GET","url":"https://lab.example.test/","status":200,"request_body":""}]`,
		"float status":       `[{"identity_label":"alice","method":"GET","url":"https://lab.example.test/","status":200.5,"request_body":"","response_body":""}]`,
		"string status":      `[{"identity_label":"alice","method":"GET","url":"https://lab.example.test/","status":"200","request_body":"","response_body":""}]`,
		"numeric body":       `[{"identity_label":"alice","method":"GET","url":"https://lab.example.test/","status":200,"request_body":"","response_body":7}]`,
		"headers not a list": `[{"identity_label":"alice","method":"GET","url":"https://lab.example.test/","status":200,"request_body":"","response_body":"","request_headers":"Authorization"}]`,
		"header entry junk":  `[{"identity_label":"alice","method":"GET","url":"https://lab.example.test/","status":200,"request_body":"","response_body":"","response_headers":[42]}]`,
		"second entry bad":   `[` + valid + `,{"identity_label":"bob"}]`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bad.json")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadExchanges(path)
			if err == nil {
				t.Fatalf("expected error, got exchanges %+v", loaded)
			}
			if loaded != nil {
				t.Fatalf("loaded = %+v on error, want nil (no partial recording)", loaded)
			}
			if !strings.Contains(err.Error(), path) {
				t.Fatalf("error %q does not name the file %q", err, path)
			}
		})
	}

	t.Run("missing file", func(t *testing.T) {
		loaded, err := LoadExchanges(filepath.Join(t.TempDir(), "nope.json"))
		if err == nil {
			t.Fatalf("expected error, got exchanges %+v", loaded)
		}
		if loaded != nil {
			t.Fatalf("loaded = %+v on error, want nil", loaded)
		}
	})
}
