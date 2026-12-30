package loginthrottle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-30 lane AQ: loginthrottle already groups per
// scheme://host, but a secret-shaped host label rode
// verbatim into Endpoint/Detail, and a fullwidth host
// spelling split one origin below the failure
// threshold. Cross-host failures must still not pool.
func TestReview30SecretHostRedacted(t *testing.T) {
	var xs []models.Exchange
	for i := 0; i < 8; i++ {
		xs = append(xs, ex("alice", "POST",
			"https://ghp_1234567890abcdefghij.example.test/login", 401))
	}
	e := only(t, Analyze(xs))
	if e.Verdict != VerdictNoThrottleObserved {
		t.Fatalf("secret-host login must still inventory: %+v", e)
	}
	if strings.Contains(e.Endpoint, "ghp_") ||
		strings.Contains(e.Detail(), "ghp_") ||
		!strings.Contains(e.Endpoint, "{redacted}") {
		t.Fatalf("secret host leaked: %+v %s", e, e.Detail())
	}
	// Two distinct secret hosts must not pool through
	// the redaction into a loud verdict.
	xs = xs[:4]
	for i := 0; i < 4; i++ {
		xs = append(xs, ex("alice", "POST",
			"https://ghp_abcdefghij1234567890.example.test/login", 401))
	}
	for _, entry := range Analyze(xs) {
		if entry.Verdict == VerdictNoThrottleObserved {
			t.Fatalf("distinct secret hosts pooled: %+v", entry)
		}
	}
	// Hand-built entry: secret host / userinfo must not
	// print at render either.
	hand := Entry{Method: "POST",
		Endpoint: "https://user:hunter2secret@ghp_1234567890abcdefghij.example.test/login",
		Verdict:  VerdictNoThrottleObserved,
		Failures: map[string]int{"alice": 8}, Hits: 8,
		Statuses: []int{401}}
	if d := hand.Detail(); strings.Contains(d, "hunter2secret") ||
		strings.Contains(d, "ghp_") {
		t.Fatalf("hand-built endpoint leaked: %s", d)
	}
	hand.Endpoint = "//ghp_1234567890abcdefghij.example.test/login"
	if d := hand.Detail(); strings.Contains(d, "ghp_") {
		t.Fatalf("protocol-relative endpoint leaked: %s", d)
	}
}

func TestReview30FullwidthHostPoolsCrossHostDoesNot(t *testing.T) {
	var xs []models.Exchange
	for i := 0; i < 4; i++ {
		xs = append(xs, ex("alice", "POST",
			"https://api.example.test/login", 401))
		xs = append(xs, ex("alice", "POST",
			"https://ａｐｉ.example.test/login", 401))
	}
	e := only(t, Analyze(xs))
	if e.Verdict != VerdictNoThrottleObserved || e.Hits != 8 ||
		e.Endpoint != "https://api.example.test/login" ||
		e.EndpointFailures != 8 {
		t.Fatalf("fullwidth host split one origin: %+v", e)
	}
	// Positive control: genuinely different hosts do
	// not pool (4+4 stays below threshold per host).
	xs = nil
	for i := 0; i < 4; i++ {
		xs = append(xs, ex("alice", "POST",
			"https://a.example.test/login", 401))
		xs = append(xs, ex("alice", "POST",
			"https://b.example.test/login", 401))
	}
	entries := Analyze(xs)
	if len(entries) != 2 {
		t.Fatalf("cross-host entries: %+v", entries)
	}
	for _, entry := range entries {
		if entry.Verdict == VerdictNoThrottleObserved ||
			entry.EndpointFailures != 4 {
			t.Fatalf("cross-host failures pooled: %+v", entry)
		}
	}
}
