package enumeration

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening sweep, 2026-12-15. These tests encode the
// correct behaviour for adversarial spellings; a failure
// here pins a production bug, it is not a test to weaken.

func hardeningWalk(identity, urlFmt string, ids ...int) []models.Exchange {
	out := []models.Exchange{}
	for _, id := range ids {
		out = append(out, ex(identity, fmt.Sprintf(urlFmt, id), 200))
	}
	return out
}

func TestHardeningIdentityNormalisation(t *testing.T) {
	// " alice " and "alice" are one identity: together
	// they walk 1..6, split neither reaches threshold
	// with a walk shape on its own half alone... each
	// half is 3 IDs, below MinDistinct entirely.
	exchanges := hardeningWalk(" alice ", "http://lab/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges, hardeningWalk("alice", "http://lab/api/users/%d", 4, 5, 6)...)
	e := only(t, Analyze(exchanges))
	if e.Identity != "alice" || e.Verdict != VerdictWalk || e.DistinctIDs != 6 {
		t.Fatalf("identity whitespace split the walk: %+v", e)
	}
	// Unattributed exchanges must not merge into a
	// fabricated walk under the empty label.
	if entries := Analyze(hardeningWalk("", "http://lab/api/users/%d", 1, 2, 3, 4, 5, 6)); len(entries) != 0 {
		t.Fatalf("empty identity fabricated an entry: %+v", entries)
	}
	// Control characters in a label must not inject
	// into Detail.
	exchanges = hardeningWalk("alice\n# forged", "http://lab/api/users/%d", 1, 2, 3, 4, 5)
	for _, entry := range Analyze(exchanges) {
		if strings.Contains(entry.Detail(), "\n") || strings.Contains(entry.Identity, "\n") {
			t.Fatalf("identity injection survived: %+v detail=%q", entry, entry.Detail())
		}
	}
}

func TestHardeningCrossHostNotMerged(t *testing.T) {
	// Same path on two hosts is two families: 3 IDs on
	// each must not merge into a 6-ID walk.
	exchanges := hardeningWalk("alice", "http://a.example.test/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges, hardeningWalk("alice", "http://b.example.test/api/users/%d", 4, 5, 6)...)
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("cross-host merge fabricated a walk: %+v", entries)
	}
	// A full walk on each host stays two entries.
	exchanges = hardeningWalk("alice", "http://a.example.test/api/users/%d", 1, 2, 3, 4, 5)
	exchanges = append(exchanges, hardeningWalk("alice", "http://b.example.test/api/users/%d", 1, 2, 3, 4, 5)...)
	if entries := Analyze(exchanges); len(entries) != 2 {
		t.Fatalf("want 2 host entries, got %+v", entries)
	}
}

func TestHardeningPathSpellingsGroup(t *testing.T) {
	// Case, dot-segment and percent-encoded spellings
	// of one family group together.
	urls := []string{
		"http://lab/api/users/1",
		"http://lab/API/USERS/2",
		"http://lab/api/./users/3",
		"http://lab/api/x/../users/4",
		"http://lab/%61pi/users/5",
		"http://lab/api/users/6",
	}
	exchanges := []models.Exchange{}
	for _, u := range urls {
		exchanges = append(exchanges, ex("alice", u, 200))
	}
	e := only(t, Analyze(exchanges))
	if e.Verdict != VerdictWalk || e.DistinctIDs != 6 {
		t.Fatalf("path spellings split grouping: %+v", e)
	}
}

func TestHardeningFamilyTemplateLeaks(t *testing.T) {
	// Short/opaque ID segments before the numeric ID
	// must fold, never print verbatim in Family.
	for _, seg := range []string{"abc123", "cust_42", "-123", "42.json", "u12345", "507f1f77bcf86cd799439011"} {
		exchanges := hardeningWalk("alice", "http://lab/api/"+seg+"/users/%d", 1, 2, 3, 4, 5)
		e := only(t, Analyze(exchanges))
		if strings.Contains(e.Family, seg) {
			t.Errorf("family %q leaks segment %q", e.Family, seg)
		}
	}
	// Matrix parameter (session-id shape) must not leak.
	exchanges := hardeningWalk("alice", "http://lab/api/users;jsessionid=zzz999secret/%d", 1, 2, 3, 4, 5)
	e := only(t, Analyze(exchanges))
	if strings.Contains(e.Family, "zzz999secret") || strings.Contains(e.Family, "jsessionid") {
		t.Fatalf("family leaks matrix parameter: %q", e.Family)
	}
	// Query/userinfo secrets never land in Family/Detail.
	exchanges = []models.Exchange{}
	for id := 1; id <= 5; id++ {
		exchanges = append(exchanges, ex("alice",
			fmt.Sprintf("http://user:s3cr3tpass@lab/api/users/%d?token=s3cr3ttoken", id), 200))
	}
	e = only(t, Analyze(exchanges))
	if strings.Contains(e.Family+e.Detail(), "s3cr3t") {
		t.Fatalf("secret leaked: family=%q detail=%q", e.Family, e.Detail())
	}
}

func TestHardeningIDSpellings(t *testing.T) {
	// Negative IDs walk like positive ones.
	exchanges := []models.Exchange{}
	for id := -5; id <= -1; id++ {
		exchanges = append(exchanges, ex("alice", fmt.Sprintf("http://lab/api/users/%d", id), 200))
	}
	if e := only(t, Analyze(exchanges)); e.Verdict != VerdictWalk || e.DistinctIDs != 5 {
		t.Fatalf("negative ID walk missed: %+v", e)
	}
	// Extension-suffixed IDs (/users/1.json) are IDs.
	exchanges = hardeningWalk("alice", "http://lab/api/users/%d.json", 1, 2, 3, 4, 5)
	if e := only(t, Analyze(exchanges)); e.Verdict != VerdictWalk {
		t.Fatalf(".json ID walk missed: %+v", e)
	}
	// Matrix-parameter ID segment (/users/1;jsessionid=x).
	exchanges = hardeningWalk("alice", "http://lab/api/users/%d;jsessionid=abc", 1, 2, 3, 4, 5)
	if e := only(t, Analyze(exchanges)); e.Verdict != VerdictWalk {
		t.Fatalf("matrix-param ID walk missed: %+v", e)
	}
	// Query-carried IDs walk too.
	exchanges = hardeningWalk("alice", "http://lab/api/users?id=%d", 1, 2, 3, 4, 5)
	if entries := Analyze(exchanges); len(entries) != 1 || entries[0].Verdict != VerdictWalk {
		t.Fatalf("query ID walk missed: %+v", entries)
	}
	// Leading zeros are the same object, not distinct IDs.
	exchanges = []models.Exchange{}
	for _, id := range []string{"001", "01", "1", "002", "2", "3"} {
		exchanges = append(exchanges, ex("alice", "http://lab/api/users/"+id, 200))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("leading-zero spellings inflated distinct count: %+v", entries)
	}
}

func TestHardeningWalkEdges(t *testing.T) {
	// Exactly MinDistinct with run exactly WalkRun: walk.
	e := only(t, Analyze(hardeningWalk("alice", "http://lab/api/users/%d", 1, 2, 3, 4, 50)))
	if e.Verdict != VerdictWalk || e.LongestRun != 4 {
		t.Fatalf("run-4 boundary: %+v", e)
	}
	// Run 3 and 3 steps: spread, not walk.
	e = only(t, Analyze(hardeningWalk("alice", "http://lab/api/users/%d", 1, 2, 3, 50, 90)))
	if e.Verdict != VerdictSpread {
		t.Fatalf("run-3 boundary: %+v", e)
	}
	// Descending consecutive IDs are still a run.
	e = only(t, Analyze(hardeningWalk("alice", "http://lab/api/users/%d", 6, 5, 4, 3, 2, 1)))
	if e.Verdict != VerdictWalk || e.LongestRun != 6 {
		t.Fatalf("descending walk: %+v", e)
	}
	// Duplicates count as hits, never as distinct IDs
	// or extra monotonic steps.
	exchanges := hardeningWalk("alice", "http://lab/api/users/%d", 1, 1, 2, 2, 3, 3, 4, 4, 5, 5)
	e = only(t, Analyze(exchanges))
	if e.Hits != 10 || e.DistinctIDs != 5 || e.MonotonicSteps != 4 {
		t.Fatalf("duplicate handling: %+v", e)
	}
	// Zero is an ID.
	e = only(t, Analyze(hardeningWalk("alice", "http://lab/api/users/%d", 0, 1, 2, 3, 4)))
	if e.Verdict != VerdictWalk || e.DistinctIDs != 5 {
		t.Fatalf("zero ID: %+v", e)
	}
}

func TestHardeningStatusBoundaries(t *testing.T) {
	exchanges := []models.Exchange{}
	statuses := []int{199, 200, 299, 300, 401, 403, 404, 405, 500}
	for i, status := range statuses {
		exchanges = append(exchanges, ex("alice", fmt.Sprintf("http://lab/api/users/%d", i+1), status))
	}
	e := only(t, Analyze(exchanges))
	if e.Successes != 2 || e.Refusals != 3 || e.Hits != 9 {
		t.Fatalf("status boundaries: %+v", e)
	}
}

func TestHardeningUnknownVerdictDetail(t *testing.T) {
	e := Entry{Identity: "alice", Family: "/api/users/{id}", DistinctIDs: 6, Verdict: "bogus"}
	if strings.Contains(e.Detail(), "without a sequential shape") {
		t.Fatalf("unknown verdict misreported as spread: %q", e.Detail())
	}
}

func TestHardeningDeterminismImmutability(t *testing.T) {
	input := []models.Exchange{}
	input = append(input, hardeningWalk("bob", "http://lab/api/users/%d", 5, 4, 3, 2, 1)...)
	input = append(input, hardeningWalk("alice", "http://lab/api/docs/%d", 10, 30, 50, 70, 90)...)
	input = append(input, hardeningWalk("alice", "http://lab/api/users/%d", 1, 2, 3, 4, 5)...)
	original := make([]models.Exchange, len(input))
	copy(original, input)
	first := Analyze(input)
	for i := 0; i < 20; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
	if !reflect.DeepEqual(input, original) {
		t.Fatalf("input mutated")
	}
}
