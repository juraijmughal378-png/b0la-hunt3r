package recorder

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 adversarial wave B: the 2026-12-27
// per-request header guard compared identity auth names
// case-sensitively and only blocked a short denylist, so a
// case variant of the identity's own custom auth header
// (x-api-key vs X-Api-Key, canonicalised by Header.Set)
// replaced the identity credential, and an auth-shaped
// header the identity does not use (a second credential)
// rode along under this identity's label — manufactured
// cross-identity proof either way.
func TestReview20261228PerRequestAuthVariantsCannotOverride(t *testing.T) {
	var gotKey, gotAuth, gotExtra string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-Api-Key")
		gotAuth = r.Header.Get("Authorization")
		gotExtra = r.Header.Get("X-Extra")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	rec := NewRecorder(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"X-Api-Key": "alice-key-123"},
	}, nil)
	if _, err := rec.Request("GET", srv.URL+"/x", map[string]string{
		"x-api-key":     "mallory-key-456",
		"Authorization": "Bearer mallory-token-456",
		"X-Extra":       "1",
	}, ""); err != nil {
		t.Fatal(err)
	}
	if gotKey != "alice-key-123" {
		t.Errorf("case-variant per-request header replaced identity credential: %q", gotKey)
	}
	if gotAuth != "" {
		t.Errorf("second credential rode under alice's label: %q", gotAuth)
	}
	// Positive control: ordinary per-request headers still merge.
	if gotExtra != "1" {
		t.Errorf("benign per-request header dropped: %q", gotExtra)
	}
	// An auth-shaped header the identity does not itself use is
	// still a second credential under its label.
	rec2 := NewRecorder(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer alice-token-123"},
	}, nil)
	if _, err := rec2.Request("GET", srv.URL+"/x", map[string]string{
		"X-Api-Key": "mallory-key-456",
	}, ""); err != nil {
		t.Fatal(err)
	}
	if gotKey != "" {
		t.Errorf("second credential (X-Api-Key) rode under alice's label: %q", gotKey)
	}
	if gotAuth != "Bearer alice-token-123" {
		t.Errorf("identity credential lost: %q", gotAuth)
	}
}

// Path-segment credentials and body-export bypasses:
// /reset-password/<token> exported verbatim while
// ?token= was redacted; a top-level JSON string body,
// *_code field names and authentication.value likewise.
func TestReview20261228PathAndBodyExportScrubbed(t *testing.T) {
	for _, raw := range []string{
		"https://lab.test/reset-password/SECRETTOKEN123",
		"https://lab.test/magic-link/SECRETTOKEN123",
		"https://lab.test/invite/SECRETTOKEN123",
	} {
		if got := scrubRecordedURL(raw); contains(got, "SECRETTOKEN123") {
			t.Errorf("scrubRecordedURL(%q) = %q, secret survives", raw, got)
		}
	}
	if got := scrubRecordedURL("https://lab.test/notes/42"); got != "https://lab.test/notes/42" {
		t.Errorf("ordinary path mangled: %q", got)
	}
	for _, body := range []string{
		`"password=SECRETVALUE"`,
		`{"invite_code":"SECRETVALUE","security_code":"SECRETVALUE","recovery_code":"SECRETVALUE"}`,
		`{"authentication":{"value":"SECRETVALUE","umail":"a@b"}}`,
	} {
		if got := scrubBodyForExport(body); contains(got, "SECRETVALUE") {
			t.Errorf("scrubBodyForExport(%q) = %q, secret survives", body, got)
		}
	}
	if got := scrubBodyForExport(`{"author":"alice","keyboard":"qwerty"}`); !contains(got, "alice") {
		t.Errorf("ordinary body mangled: %q", got)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
