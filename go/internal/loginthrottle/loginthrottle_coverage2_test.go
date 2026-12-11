package loginthrottle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session, round 2.
// The remaining uncovered branches were subject()'s
// method-less form and the sort's method tiebreak.
func TestSubjectMethodless(t *testing.T) {
	e := Entry{Endpoint: "/api/login", Method: "POST"}
	if got := e.subject(); got != "POST /api/login" {
		t.Fatalf("subject = %q", got)
	}
	e.Method = ""
	if got := e.subject(); got != "/api/login" {
		t.Fatalf("methodless subject = %q", got)
	}
}

func TestSortMethodTiebreak(t *testing.T) {
	// Same endpoint, same verdict (many failures,
	// no throttle): the method tiebreak orders GET
	// before POST.
	exchanges := []models.Exchange{}
	for i := 0; i < 8; i++ {
		exchanges = append(exchanges,
			ex("alice", "POST", "https://api.example.test/api/login", 401),
			ex("alice", "GET", "https://api.example.test/api/login", 401))
	}
	entries := Analyze(exchanges)
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2: %+v", len(entries), entries)
	}
	if entries[0].Method != "GET" || entries[1].Method != "POST" {
		t.Fatalf("order = %s, %s", entries[0].Method, entries[1].Method)
	}
	if entries[0].Verdict != entries[1].Verdict {
		t.Fatalf("verdicts differ: %s vs %s", entries[0].Verdict, entries[1].Verdict)
	}
	if !strings.Contains(entries[0].Detail(), "GET") {
		t.Fatalf("detail = %q", entries[0].Detail())
	}
}
