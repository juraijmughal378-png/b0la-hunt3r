package sessionfix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AK wave5 (2026-12-30): false signal. A login that
// rotates (sets a fresh session cookie) consumes the
// pre-auth session supply, exactly as a clearing logout
// does (review 2026-12-28b). The supply was never cleared
// on rotation, so a second, cookie-less login was
// convicted loud of no-rotation on stale evidence: the
// session it kept was the post-auth one rotation issued,
// not a plantable pre-auth ID.
func TestReview20261230RotationConsumesPreAuthSupply(t *testing.T) {
	preAuth := models.Exchange{IdentityLabel: "anonymous", Method: "GET", Status: 200,
		URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()}
	loginRotate := models.Exchange{IdentityLabel: "alice", Method: "POST", Status: 302,
		URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()}
	loginNoCookie := models.Exchange{IdentityLabel: "alice", Method: "POST", Status: 302,
		URL: "https://api.example.test/login", ResponseHeaders: noHeaders()}

	entries := Analyze([]models.Exchange{preAuth, loginRotate, loginNoCookie})
	if e, ok := verdicts(entries)[VerdictNoRotation]; ok {
		t.Errorf("stale pre-auth supply after rotation: %+v, want no no-rotation", e)
	}
	if e, ok := verdicts(entries)[VerdictRotation]; !ok || e.Hits != 1 {
		t.Errorf("rotation control: %+v, want rotation hits=1", entries)
	}
	if e, ok := verdicts(entries)[VerdictTokenLogin]; !ok || e.Hits != 1 {
		t.Errorf("post-rotation login: %+v, want token-login hits=1", entries)
	}

	// Positive control: a fresh pre-auth cookie after the
	// rotation re-arms the judgement — the next cookie-less
	// login is loud again.
	entries = Analyze([]models.Exchange{preAuth, loginRotate, preAuth, loginNoCookie})
	if e, ok := verdicts(entries)[VerdictNoRotation]; !ok || !e.Loud || e.Hits != 1 {
		t.Errorf("fresh pre-auth after rotation: %+v, want loud no-rotation hits=1", entries)
	}
	// Positive control: without any rotation, the original
	// pre-auth supply still convicts a cookie-less login.
	entries = Analyze([]models.Exchange{preAuth, loginNoCookie})
	if e, ok := verdicts(entries)[VerdictNoRotation]; !ok || !e.Loud || e.Hits != 1 {
		t.Errorf("no-rotation control: %+v, want loud no-rotation hits=1", entries)
	}
}
