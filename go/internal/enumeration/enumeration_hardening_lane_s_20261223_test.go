package enumeration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane S 2026-12-23 adversarial review: ordinary words
// carrying a secret prefix as a substring (task-force,
// risk-management, asian) must not redact, merge families
// or fabricate a walk; route words with one trailing
// digit (oauth2, http2) are structure, not ID values; a
// constant principal/context query ID must not mask the
// varying object ID; Detail() re-scrubs hand-built entries.

func TestLaneSOrdinaryWordsDoNotMergeFamilies(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 1; i <= 3; i++ {
		exchanges = append(exchanges,
			ex("alice", fmt.Sprintf("http://lab/task-force/docs/%d", i), 200))
	}
	for i := 4; i <= 6; i++ {
		exchanges = append(exchanges,
			ex("alice", fmt.Sprintf("http://lab/risk-management/docs/%d", i), 200))
	}
	// Three distinct IDs per family: below MinDistinct, so
	// no entry at all. Merged under {redacted} they were a
	// fabricated 6-ID walk.
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("ordinary words merged into a walk: %+v", entries)
	}
	// The family name itself stays printable, and an
	// ordinary identity is not redacted.
	e := only(t, Analyze(h19Walk("asian-user",
		"http://lab/asia/task-force/docs/%d", 1, 2, 3, 4, 5)))
	if e.Identity != "asian-user" ||
		e.Family != "/asia/task-force/docs/{id}" {
		t.Fatalf("ordinary word redacted: %+v", e)
	}
	// Real credential shapes still fold, glued or not.
	for _, seg := range []string{
		"sk-live-abcdef", "xsk-live-abcdefgh1234",
		"token=sk-live-abcdef", "{sk-live-abcdef}",
	} {
		e := only(t, Analyze(h19Walk("alice",
			"http://lab/api/"+seg+"/users/%d", 1, 2, 3, 4, 5)))
		if strings.Contains(e.Family, "sk-live") ||
			strings.Contains(e.Family, "abcdef") {
			t.Errorf("family %q leaks segment %q", e.Family, seg)
		}
	}
}

func TestLaneSRouteWordTrailingDigitStays(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 1; i <= 3; i++ {
		exchanges = append(exchanges,
			ex("alice", fmt.Sprintf("http://lab/oauth2/docs/%d", i), 200))
	}
	for i := 4; i <= 6; i++ {
		exchanges = append(exchanges,
			ex("alice", fmt.Sprintf("http://lab/http2/docs/%d", i), 200))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("oauth2/http2 merged into a walk: %+v", entries)
	}
	e := only(t, Analyze(h19Walk("alice",
		"http://lab/oauth2/docs/%d", 1, 2, 3, 4, 5)))
	if e.Family != "/oauth2/docs/{id}" || e.Verdict != VerdictWalk {
		t.Fatalf("oauth2 family = %+v", e)
	}
	// Digit-heavy short IDs before the object ID still fold.
	e = only(t, Analyze(h19Walk("alice",
		"http://lab/abc123/docs/%d", 1, 2, 3, 4, 5)))
	if strings.Contains(e.Family, "abc123") {
		t.Fatalf("short ID segment leaked: %+v", e)
	}
}

func TestLaneSQueryPrincipalDoesNotMaskObject(t *testing.T) {
	for _, format := range []string{
		"http://lab/docs?user_id=7&document_id=%d",
		"http://lab/docs?document_id=%d&user_id=7",
		"http://lab/docs?tenant_id=9&document_id=%d",
		"http://lab/docs?account_id=9&document_id=%d",
		"http://lab/docs?ownerId=7&documentId=%d",
	} {
		entries := Analyze(h19Walk("alice", format, 1, 2, 3, 4, 5, 6))
		if len(entries) != 1 || entries[0].Verdict != VerdictWalk ||
			entries[0].DistinctIDs != 6 {
			t.Errorf("%s: query object walk masked: %+v", format, entries)
		}
	}
	// A lone principal ID still walks: user-ID enumeration
	// is enumeration.
	entries := Analyze(h19Walk("alice",
		"http://lab/users?user_id=%d", 1, 2, 3, 4, 5))
	if len(entries) != 1 || entries[0].Verdict != VerdictWalk {
		t.Fatalf("lone user_id walk missed: %+v", entries)
	}
}

func TestLaneSDetailScrubsHandBuiltEntry(t *testing.T) {
	e := Entry{
		Identity:    "alice\nFAKE LINE",
		Family:      "/x/sk-live-secretvalue/12345/{id}",
		DistinctIDs: 6,
		Verdict:     VerdictWalk,
	}
	d := e.Detail()
	if strings.ContainsAny(d, "\n\r") ||
		strings.Contains(d, "sk-live") ||
		strings.Contains(d, "secretvalue") ||
		strings.Contains(d, "12345") {
		t.Fatalf("hand-built entry leaked in Detail: %q", d)
	}
	// A normal template renders unchanged.
	e = Entry{Identity: "alice", Family: "/api/users/{id}",
		DistinctIDs: 6, Verdict: VerdictSpread}
	if d := e.Detail(); !strings.Contains(d, "/api/users/{id}") {
		t.Fatalf("normal family mangled: %q", d)
	}
	e.Family = "/api/users?id={id}"
	if d := e.Detail(); !strings.Contains(d, "/api/users?id={id}") {
		t.Fatalf("query family mangled: %q", d)
	}
}
