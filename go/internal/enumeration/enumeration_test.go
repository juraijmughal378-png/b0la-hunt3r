package enumeration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, url string, status int) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        "GET",
		URL:           url,
		Status:        status,
		ResponseBody:  "{}",
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestEnumerationWalk(t *testing.T) {
	exchanges := []models.Exchange{}
	for id := 100; id < 108; id++ {
		exchanges = append(exchanges, ex("bob", fmt.Sprintf("http://lab/api/users/%d", id), 200))
	}
	e := only(t, Analyze(exchanges))
	if e.Verdict != VerdictWalk || e.DistinctIDs != 8 || e.LongestRun != 8 || e.MonotonicSteps != 7 {
		t.Fatalf("entry = %+v", e)
	}
	if e.Family != "/api/users/{id}" {
		t.Fatalf("family = %s", e.Family)
	}
}

func TestEnumerationSpread(t *testing.T) {
	exchanges := []models.Exchange{}
	for _, id := range []int{3, 17, 42, 90, 130, 500} {
		exchanges = append(exchanges, ex("alice", fmt.Sprintf("http://lab/api/documents/%d", id), 200))
	}
	e := only(t, Analyze(exchanges))
	if e.Verdict != VerdictSpread || e.DistinctIDs != 6 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestBelowThresholdOmitted(t *testing.T) {
	exchanges := []models.Exchange{}
	for id := 1; id <= 4; id++ {
		exchanges = append(exchanges, ex("bob", fmt.Sprintf("http://lab/api/users/%d", id), 200))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestRefusalsCounted(t *testing.T) {
	exchanges := []models.Exchange{}
	for id := 1; id <= 6; id++ {
		status := 200
		if id%2 == 0 {
			status = 403
		}
		exchanges = append(exchanges, ex("bob", fmt.Sprintf("http://lab/api/orders/%d", id), status))
	}
	e := only(t, Analyze(exchanges))
	if e.Successes != 3 || e.Refusals != 3 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestPerIdentitySeparation(t *testing.T) {
	exchanges := []models.Exchange{}
	for id := 1; id <= 3; id++ {
		exchanges = append(exchanges, ex("alice", fmt.Sprintf("http://lab/api/users/%d", id), 200))
		exchanges = append(exchanges, ex("bob", fmt.Sprintf("http://lab/api/users/%d", id+10), 200))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNestedFamily(t *testing.T) {
	exchanges := []models.Exchange{}
	for id := 1; id <= 5; id++ {
		exchanges = append(exchanges, ex("bob", fmt.Sprintf("http://lab/api/tenants/9/users/%d", id), 200))
	}
	e := only(t, Analyze(exchanges))
	if e.Family != "/api/tenants/{id}/users/{id}" {
		t.Fatalf("family = %s", e.Family)
	}
}

func TestNonNumericIDsIgnored(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < 6; i++ {
		exchanges = append(exchanges, ex("bob", "http://lab/api/users/550e8400-e29b-41d4-a716-44665544000"+fmt.Sprint(i), 200))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSeveritySort(t *testing.T) {
	exchanges := []models.Exchange{}
	for _, id := range []int{3, 17, 42, 90, 130} {
		exchanges = append(exchanges, ex("alice", fmt.Sprintf("http://lab/api/aaa/%d", id), 200))
	}
	for id := 1; id <= 5; id++ {
		exchanges = append(exchanges, ex("bob", fmt.Sprintf("http://lab/api/zzz/%d", id), 200))
	}
	entries := Analyze(exchanges)
	if len(entries) != 2 || entries[0].Verdict != VerdictWalk || entries[1].Verdict != VerdictSpread {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailMentionsWalk(t *testing.T) {
	exchanges := []models.Exchange{}
	for id := 1; id <= 6; id++ {
		exchanges = append(exchanges, ex("bob", fmt.Sprintf("http://lab/api/users/%d", id), 200))
	}
	e := only(t, Analyze(exchanges))
	if !strings.Contains(e.Detail(), "walk shape") {
		t.Fatalf("detail = %q", e.Detail())
	}
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := []models.Exchange{}
	for i := 0; i < 100; i++ {
		exchanges = append(exchanges,
			ex("alice", fmt.Sprintf("http://lab/api/users/%d", i), 200),
			ex("bob", fmt.Sprintf("http://lab/api/documents/%d", i*7), 200),
			ex("alice", "http://lab/api/profile", 200),
			ex("bob", fmt.Sprintf("http://lab/api/orders/%d", i), 403),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(exchanges)
	}
}
