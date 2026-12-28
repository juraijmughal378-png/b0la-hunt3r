package sessionfix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: a logout that sets a
// session cookie is the clearing shape — it expires the
// client session, including any pre-auth session observed
// earlier. The pre-auth supply was never cleared, so a
// later login with no fresh pre-auth cookie in between
// was convicted loud of no-rotation on stale evidence:
// there was no plantable session left to survive it.
func TestReviewLogoutClearConsumesPreAuthSupply(t *testing.T) {
	preAuth := models.Exchange{IdentityLabel: "anonymous", Method: "GET", Status: 200,
		URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()}
	login := models.Exchange{IdentityLabel: "alice", Method: "POST", Status: 302,
		URL: "https://api.example.test/login", ResponseHeaders: noHeaders()}
	logoutClear := models.Exchange{IdentityLabel: "alice", Method: "POST", Status: 200,
		URL: "https://api.example.test/logout", ResponseHeaders: sessionCookie()}

	entries := Analyze([]models.Exchange{preAuth, login, logoutClear, login})
	// First login is genuinely loud (pre-auth survived it);
	// the second must not add a hit on stale supply.
	if e, ok := verdicts(entries)[VerdictNoRotation]; !ok || e.Hits != 1 {
		t.Errorf("stale pre-auth supply: got %+v, want no-rotation hits=1", entries)
	}
	if e, ok := verdicts(entries)[VerdictTokenLogin]; !ok || e.Hits != 1 {
		t.Errorf("post-clear login: got %+v, want token-login hits=1", entries)
	}

	// Positive control: a fresh pre-auth cookie after the
	// clearing logout re-arms the judgement — the next
	// cookie-less login is loud again.
	entries = Analyze([]models.Exchange{preAuth, login, logoutClear, preAuth, login})
	if e, ok := verdicts(entries)[VerdictNoRotation]; !ok || e.Hits != 2 {
		t.Errorf("fresh pre-auth after clear: got %+v, want no-rotation hits=2", entries)
	}

	// Negative control: a logout that clears nothing leaves
	// the old session in place, so the supply persists and
	// the next cookie-less login stays loud.
	logoutNoClear := models.Exchange{IdentityLabel: "alice", Method: "POST", Status: 200,
		URL: "https://api.example.test/logout", ResponseHeaders: noHeaders()}
	entries = Analyze([]models.Exchange{preAuth, login, logoutNoClear, login})
	if e, ok := verdicts(entries)[VerdictNoRotation]; !ok || e.Hits != 2 {
		t.Errorf("no-clear logout: got %+v, want no-rotation hits=2", entries)
	}
}
