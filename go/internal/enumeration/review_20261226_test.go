package enumeration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26 (wave 5): typed query-ID pooling, disguised
// query names/digits, credential-shaped identity labels, and
// inet_aton loopback spellings splitting one origin.

func r26Walk(label, format string, ids ...int) []models.Exchange {
	out := []models.Exchange{}
	for _, id := range ids {
		out = append(out, ex(label, fmt.Sprintf(format, id), 200))
	}
	return out
}

func TestReview20261226QueryParamTypesNotPooled(t *testing.T) {
	// user_id 1-3 plus order_id 4-6 is not one walk of one
	// object family: the parameter name is the type.
	exchanges := r26Walk("alice", "https://lab.example.test/api/items?user_id=%d", 1, 2, 3)
	exchanges = append(exchanges,
		r26Walk("alice", "https://lab.example.test/api/items?order_id=%d", 4, 5, 6)...)
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("distinct query ID types pooled into %+v", got)
	}
	// Positive control: one typed parameter walked in full.
	got := Analyze(r26Walk("alice",
		"https://lab.example.test/api/items?order_id=%d", 1, 2, 3, 4, 5, 6))
	if len(got) != 1 || got[0].Verdict != VerdictWalk ||
		!strings.Contains(got[0].Family, "?order_id={id}") {
		t.Fatalf("typed query walk = %+v", got)
	}
	if d := got[0].Detail(); !strings.Contains(d, "?order_id={id}") {
		t.Fatalf("detail lost typed family: %q", d)
	}
}

func TestReview20261226SecretQueryParamNameNotPrintedOrPooled(t *testing.T) {
	exchanges := r26Walk("alice",
		"https://lab.example.test/api/items?sk-live-aaaa1111_id=%d", 1, 2, 3)
	exchanges = append(exchanges, r26Walk("alice",
		"https://lab.example.test/api/items?sk-live-bbbb2222_id=%d", 4, 5, 6)...)
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("distinct secret-named params pooled into %+v", got)
	}
	got := Analyze(r26Walk("alice",
		"https://lab.example.test/api/items?sk-live-aaaa1111_id=%d", 1, 2, 3, 4, 5))
	if len(got) != 1 || strings.Contains(got[0].Family, "sk-live") ||
		strings.Contains(got[0].Detail(), "sk-live") {
		t.Fatalf("secret param name leaked: %+v", got)
	}
}

func TestReview20261226DisguisedQueryNameAndDigits(t *testing.T) {
	// Fullwidth parameter name and fullwidth digits are the
	// same ?id= walk a browser/server stack resolves.
	exchanges := []models.Exchange{}
	for _, d := range []string{"１", "２", "３", "４", "５", "６"} {
		exchanges = append(exchanges,
			ex("alice", "https://lab.example.test/api/users?ｉｄ="+d, 200))
	}
	got := Analyze(exchanges)
	if len(got) != 1 || got[0].Verdict != VerdictWalk || got[0].DistinctIDs != 6 {
		t.Fatalf("fullwidth query walk missed: %+v", got)
	}
	// Arabic-Indic digits in the path are numeric IDs too
	// (idanalysis already folds them).
	exchanges = nil
	for _, d := range []string{"١", "٢", "٣", "٤", "٥", "٦"} {
		exchanges = append(exchanges,
			ex("alice", "https://lab.example.test/api/users/"+d, 200))
	}
	got = Analyze(exchanges)
	if len(got) != 1 || got[0].Verdict != VerdictWalk || got[0].DistinctIDs != 6 {
		t.Fatalf("arabic-indic path walk missed: %+v", got)
	}
}

func TestReview20261226CredentialLabelRedacted(t *testing.T) {
	for _, label := range []string{"password=hunter2", "alice:hunter2", "token=abc123"} {
		got := Analyze(r26Walk(label, "https://lab.example.test/api/users/%d", 1, 2, 3, 4, 5))
		if len(got) != 1 || got[0].Identity != "{redacted}" ||
			strings.Contains(got[0].Detail(), "hunter2") ||
			strings.Contains(got[0].Detail(), "abc123") {
			t.Fatalf("label %q leaked: %+v", label, got)
		}
	}
	// Positive control: an ordinary label still prints.
	got := Analyze(r26Walk("alice", "https://lab.example.test/api/users/%d", 1, 2, 3, 4, 5))
	if len(got) != 1 || got[0].Identity != "alice" {
		t.Fatalf("ordinary label = %+v", got)
	}
}

func TestReview20261226AtonLoopbackOriginPools(t *testing.T) {
	// 2130706433 is inet_aton spelling of 127.0.0.1: one
	// origin with localhost, not two half-walks.
	exchanges := r26Walk("alice", "http://2130706433/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges,
		r26Walk("alice", "http://localhost/api/users/%d", 4, 5, 6)...)
	got := Analyze(exchanges)
	if len(got) != 1 || got[0].DistinctIDs != 6 || got[0].Verdict != VerdictWalk {
		t.Fatalf("aton loopback split one origin: %+v", got)
	}
	// Positive control: genuinely distinct origins stay split.
	exchanges = r26Walk("alice", "https://a.example.test/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges,
		r26Walk("alice", "https://b.example.test/api/users/%d", 4, 5, 6)...)
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("distinct origins pooled: %+v", got)
	}
}
