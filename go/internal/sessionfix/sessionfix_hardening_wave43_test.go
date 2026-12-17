package sessionfix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 43: identity padding must not split aggregation
// or inject Detail lines.
func TestWave43IdentityNormalisation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: "GET", Status: 200,
			URL:             "https://api.example.test/account?sid=secretvalue1",
			ResponseHeaders: noHeaders()},
		{IdentityLabel: "alice\nFAKE", Method: "GET", Status: 200,
			URL:             "https://api.example.test/account?sid=secretvalue2",
			ResponseHeaders: noHeaders()},
	})
	e, ok := verdicts(entries)[VerdictIDInURL]
	if !ok || e.Hits != 2 || len(e.Identities) != 1 ||
		e.Identities[0] != "alice" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), "\n") ||
		strings.Contains(e.Detail(), "secretvalue") {
		t.Fatalf("detail leak/injection: %q", e.Detail())
	}
}

// Loopback spellings name one host for pre-auth pairing:
// a cookie set via 127.0.0.1 and a login via localhost
// (same port) is still the fixation shape.
func TestWave43LoopbackHostPairing(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL:             "http://127.0.0.1:8080/login",
			ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL:             "http://localhost:8080/login",
			ResponseHeaders: noHeaders()},
	})
	if e, ok := verdicts(entries)[VerdictNoRotation]; !ok || !e.Loud {
		t.Fatalf("loopback pairing missed: %+v", entries)
	}
	// A different port is a different authority: no pairing.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL:             "http://127.0.0.1:8080/login",
			ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL:             "http://localhost:9090/login",
			ResponseHeaders: noHeaders()},
	})
	if _, ok := verdicts(entries)[VerdictNoRotation]; ok {
		t.Fatalf("cross-port pairing invented: %+v", entries)
	}
}

// A percent-encoded matrix parameter name still carries
// the session ID; the value never reaches the entry.
func TestWave43EncodedMatrixParam(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:             "https://api.example.test/account;%6asessionid=secretvalue",
			ResponseHeaders: noHeaders()},
	})
	e, ok := verdicts(entries)[VerdictIDInURL]
	if !ok || !e.Loud {
		t.Fatalf("encoded matrix param missed: %+v", entries)
	}
	if strings.Contains(e.Detail()+e.Template, "secretvalue") {
		t.Fatalf("value leaked: %+v", e)
	}
}

// DELETE on a session resource by ID is the REST logout
// shape; without a clearing cookie on a session host it
// is loud.
func TestWave43DeleteSessionByIDLogout(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:             "https://api.example.test/account",
			ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "DELETE", Status: 204,
			URL:             "https://api.example.test/sessions/550e8400-e29b-41d4-a716-446655440000",
			ResponseHeaders: noHeaders()},
	})
	if e, ok := verdicts(entries)[VerdictLogoutNoClr]; !ok || !e.Loud {
		t.Fatalf("DELETE /sessions/{id} logout missed: %+v", entries)
	}
}

// Encoded controls/separators in a segment must not
// forge template segments or Detail lines.
func TestWave43TemplateControls(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:             "https://api.example.test/logout%0aFAKE",
			ResponseHeaders: noHeaders()},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:             "https://api.example.test/a%2Flogin",
			ResponseHeaders: noHeaders()},
	})
	for _, e := range entries {
		if strings.Contains(e.Template, "\n") ||
			strings.Contains(e.Detail(), "\n") {
			t.Fatalf("template/detail injection: %+v", e)
		}
	}
	// The %2F segment is one segment, not a login route.
	if _, ok := verdicts(entries)[VerdictTokenLogin]; ok {
		t.Fatalf("encoded slash forged a login segment: %+v", entries)
	}
}
