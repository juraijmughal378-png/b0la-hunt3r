package dirlisting

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5 (2026-12-30): missing provider prefixes leaked as
// identity labels; h5/h6/caption markers Analyze produces
// were dropped by Detail; and a hand-built served verdict
// with only a 403 and no marker still asserted a listing.
func TestReview20261230ProviderKeysMarkersAndDetailGuard(t *testing.T) {
	body := "<html><head><title>Index of /files</title></head><body>x</body></html>"
	for _, secret := range []string{
		"xai-SHORTSECRET1", "ya29.SHORTSECRET1", "r8_SHORTSECRET1",
		"pplx-SHORTSECRET1", "sq0atp-SHORTSECRET1", "hvs.SHORTSECRET1",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: secret, Method: "GET", Status: 200,
				URL: "https://app.test/files/" + secret, ResponseBody: body},
		})
		if len(entries) != 1 {
			t.Fatalf("%s: entries = %+v", secret, entries)
		}
		joined := entries[0].Template + entries[0].Detail() +
			strings.Join(entries[0].Identities, ",")
		if strings.Contains(strings.ToLower(joined), "shortsecret1") {
			t.Fatalf("%s leaked: %q", secret, joined)
		}
	}
	// Markers Analyze emits must survive Detail.
	genuine := Entry{Verdict: VerdictServed, Method: "GET", Template: "/files",
		Hits: 1, Identities: []string{"alice"}, Statuses: []int{200},
		Markers: []string{"h5-index-of", "h6-index-of", "caption-index-of"}}
	if d := genuine.Detail(); !strings.Contains(d, "serves a directory listing") ||
		!strings.Contains(d, "h5-index-of") || !strings.Contains(d, "caption-index-of") {
		t.Fatalf("genuine detail broken: %q", d)
	}
	// Unsupported verdicts must not assert the signal.
	for _, e := range []Entry{
		{Verdict: VerdictServed, Method: "GET", Template: "/x", Statuses: []int{403}},
		{Verdict: VerdictBlocked, Method: "GET", Template: "/x", Hits: 1,
			Statuses: []int{200}, Markers: []string{"index-of-in-403-body"}},
		{Verdict: VerdictParentLink, Method: "GET", Template: "/x", Hits: 1,
			Statuses: []int{200}, Markers: []string{"parent-directory-link"}},
	} {
		if d := e.Detail(); strings.Contains(d, "serves a directory listing") ||
			strings.Contains(d, "autoindex is enabled behind the refusal") ||
			strings.Contains(d, "probable themed directory listing") {
			t.Fatalf("unsupported verdict asserted: %q", d)
		}
	}
}
