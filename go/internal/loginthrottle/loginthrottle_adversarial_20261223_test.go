package loginthrottle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AB 2026-12-23: secret/email-shaped identity labels
// must never print in Entry or Detail (sibling rule).
func TestAdversarialSecretIdentityLabelRedacted(t *testing.T) {
	for _, label := range []string{
		"ghp_SHORTSECRETVALUE", "alice@example.test",
		"sk-proj-SHORTSECRET", strings.Repeat("a", 200),
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex(label, "POST", "https://api.example.test/login", 401),
		}))
		if strings.Contains(e.Detail(), label) {
			t.Fatalf("label %q leaked in detail %q", label, e.Detail())
		}
		for _, id := range e.Identities {
			if id == label {
				t.Fatalf("label %q leaked in identities %q", label, e.Identities)
			}
		}
		for id := range e.Failures {
			if id == label {
				t.Fatalf("label %q leaked in failures %v", label, e.Failures)
			}
		}
	}
	// Hand-built entry scrubbed at render too.
	e := Entry{Method: "POST", Endpoint: "https://api.example.test/login/jsessionid=SHORTSECRET?x=1",
		Verdict: VerdictFewFailures, Identities: []string{"ghp_SHORTSECRETVALUE"},
		Failures: map[string]int{"ghp_SHORTSECRETVALUE": 1}, Hits: 1, Statuses: []int{401}}
	if strings.Contains(e.Detail(), "SHORTSECRET") {
		t.Fatalf("hand-built detail leaked: %q", e.Detail())
	}
}

// Session-carrier pair segments in the template must not
// print short values.
func TestAdversarialSessionCarrierPairNotPrinted(t *testing.T) {
	for _, seg := range []string{
		"jsessionid=SHORTSECRET", "sessionid=SHORTSECRET",
		"PHPSESSID=SHORTSECRET", "auth_token=SHORTSECRET",
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/login/"+seg, 401),
		}))
		if strings.Contains(e.Endpoint, "SHORTSECRET") ||
			strings.Contains(e.Detail(), "SHORTSECRET") {
			t.Fatalf("%s leaked: endpoint=%q detail=%q", seg, e.Endpoint, e.Detail())
		}
	}
}

// Common lockout phrasings are throttle evidence; common
// 400/422 credential-failure phrasings are failures.
func TestAdversarialLockoutAndFailurePhrasings(t *testing.T) {
	for _, body := range []string{
		`{"error":"too many login attempts"}`,
		`{"error":"account has been locked"}`,
		`{"error":"account is temporarily locked"}`,
		`{"error":"login attempts exceeded"}`,
		`{"error":"please try again later"}`,
		`{"error":"account temporarily blocked"}`,
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			exBody("alice", "POST", "https://api.example.test/login", 403, body),
		}))
		if e.Verdict != VerdictThrottleObserved || e.Throttled != 1 {
			t.Errorf("body %s: verdict=%s throttled=%d, want throttle_observed/1",
				body, e.Verdict, e.Throttled)
		}
	}
	for _, tc := range []struct {
		status int
		body   string
	}{
		{400, `{"error":"invalid password"}`},
		{400, `{"error":"wrong password"}`},
		{400, `{"error":"bad credentials"}`},
		{400, `{"error":"authentication failed"}`},
		{422, `{"error":"invalid credentials"}`},
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			exBody("alice", "POST", "https://api.example.test/login", tc.status, tc.body),
		}))
		if e.TotalFailures() != 1 || e.Verdict != VerdictFewFailures {
			t.Errorf("status %d body %s: failures=%d verdict=%s, want 1/few_failures",
				tc.status, tc.body, e.TotalFailures(), e.Verdict)
		}
	}
}

// Body spelling variants match; incidental words do not.
func TestAdversarialBodySpellingVariants(t *testing.T) {
	for _, body := range []string{
		`{"error":"account-locked"}`,
		"{\"error\":\"too\nmany attempts\"}",
		`{"error":"ｔｏｏ many attempts"}`,
		"{\"error\":\"locked\u200b out\"}",
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			exBody("alice", "POST", "https://api.example.test/login", 403, body),
		}))
		if e.Throttled != 1 {
			t.Errorf("body %q: throttled=%d, want 1", body, e.Throttled)
		}
	}
	for _, body := range []string{
		`{"hint":"too many cooks"}`,
		`{"status":"account unlocked"}`,
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			exBody("alice", "POST", "https://api.example.test/login", 403, body),
		}))
		if e.Throttled != 0 {
			t.Errorf("body %q: throttled=%d, want 0", body, e.Throttled)
		}
	}
	// Ordinary identity labels stay readable.
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/login", 401),
	}))
	if len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("ordinary label changed: %q", e.Identities)
	}
}

// Encoded-slash and dot-segment spellings resolve like a
// browser/server route; a non-extension dotted suffix is
// not a login route.
func TestAdversarialAuthPathResolution(t *testing.T) {
	for _, path := range []string{"/%2Flogin", "/x/../login", "/sign_in", "/log_in"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test"+path, 401),
		})
		if len(entries) != 1 {
			t.Errorf("path %s: want 1 entry, got %d", path, len(entries))
		}
	}
	for _, path := range []string{"/login/../search", "/login.backup", "/session.data"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test"+path, 401),
		})
		if len(entries) != 0 {
			t.Errorf("path %s: want 0 entries, got %+v", path, entries)
		}
	}
}

// Retry-After recorded with underscore/fullwidth spelling
// is still throttle evidence.
func TestAdversarialRetryAfterSpellings(t *testing.T) {
	for _, name := range []string{"retry_after", "Ｒｅｔｒｙ-Ａｆｔｅｒ"} {
		x := ex("alice", "POST", "https://api.example.test/login", 401)
		x.ResponseHeaders = []models.HeaderRecord{{Name: name, Present: true}}
		e := hardeningOnly(t, Analyze([]models.Exchange{x}))
		if e.Throttled != 1 || e.Verdict != VerdictThrottleObserved {
			t.Errorf("header %q: throttled=%d verdict=%s", name, e.Throttled, e.Verdict)
		}
	}
}
