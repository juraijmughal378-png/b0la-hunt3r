package sessionfix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Math-bold / small-cap spellings render as plain letters:
// method, login segment, set-cookie header and identity
// twins must judge/aggregate as the plain spelling.
func TestReviewMathSmallCapSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "𝐚lice", Method: "𝐏𝐎𝐒𝐓", Status: 302,
			URL: "https://api.example.test/𝐥𝐨𝐠𝐢𝐧", ResponseHeaders: noHeaders()},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
	})
	e, ok := verdicts(entries)[VerdictNoRotation]
	if !ok || e.Hits != 2 || len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("math-bold login evaded/split: %+v", entries)
	}
	// A math-bold set-cookie header is still rotation.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: "https://api.example.test/login",
			ResponseHeaders: []models.HeaderRecord{{Name: "𝐬𝐞𝐭-𝐜𝐨𝐨𝐤𝐢𝐞", Present: true,
				Cookies: []models.CookieFlags{{SessionLike: true}}}}},
	})
	if _, ok := verdicts(entries)[VerdictRotation]; !ok {
		t.Fatalf("math-bold set-cookie not credited: %+v", entries)
	}
}

// Secret prefixes and comma-forged identity lists must not
// print through labels or Detail.
func TestReviewLabelLeaks(t *testing.T) {
	for _, label := range []string{"whsec_abc123def456", "rk_live_abc123def456", "hf_abc123def456"} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: label, Method: "GET", Status: 200,
				URL: "https://api.example.test/home;jsessionid=abc123"},
		})
		if len(entries) == 0 || strings.Contains(entries[0].Detail(), label) {
			t.Fatalf("secret label %q leaked: %+v", label, entries)
		}
	}
	d := Entry{Method: "GET", Template: "/home", Verdict: VerdictIDInURL,
		Hits: 1, Identities: []string{"alice,bob"}, Statuses: []int{200, 200}}.Detail()
	if strings.Contains(d, "alice, bob") || strings.Count(d, "200") != 1 {
		t.Fatalf("comma identity / duplicate status inflated Detail: %s", d)
	}
}

// A homograph host is a different origin: its pre-auth
// cookie must not fabricate no-rotation on the Latin host.
func TestReviewHomographHostNotPooled(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://аpi.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
	})
	if _, ok := verdicts(entries)[VerdictNoRotation]; ok {
		t.Fatalf("homograph host pooled across origins: %+v", entries)
	}
	// Positive control: same host still fires loud.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
	})
	if _, ok := verdicts(entries)[VerdictNoRotation]; !ok {
		t.Fatalf("positive control lost: %+v", entries)
	}
}
