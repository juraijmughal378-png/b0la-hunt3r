package shadow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AC (2026-12-23): the effective-method cache key
// gated the URL part on the plain spelling "method", so
// a percent-encoded override key (?_%6dethod=DELETE),
// which effectiveMethod's query parse decodes, reused
// whichever effective method the first plain recording
// cached — and vice versa. The exercised/zombie split
// was order-dependent: plain-first left DELETE a zombie,
// override-first left POST a zombie, both with every
// exchange "matched".
func TestLaneACEncodedMethodOverrideNotCachedAway(t *testing.T) {
	spec := parseSpec(t, `{"paths":{"/users/{id}":{
		"post":{"operationId":"mkUser"},
		"delete":{"operationId":"delUser"}}}}`)
	plain := ex("alice", "POST", "https://h/users/1", 200)
	encoded := ex("alice", "POST", "https://h/users/2?_%6dethod=DELETE", 200)
	for _, exchanges := range [][]models.Exchange{
		{plain, encoded},
		{encoded, plain},
	} {
		report := Analyze(spec, exchanges)
		if report.ExercisedOps != 2 || len(report.Zombie) != 0 ||
			len(report.Shadow) != 0 || report.MatchedExchanges != 2 {
			t.Fatalf("order %v: exercised=%d zombie=%+v shadow=%+v matched=%d, want both operations exercised",
				[]string{exchanges[0].URL, exchanges[1].URL},
				report.ExercisedOps, report.Zombie, report.Shadow,
				report.MatchedExchanges)
		}
	}
	// The plain spelling still tunnels, and a query with
	// no override changes nothing.
	report := Analyze(spec, []models.Exchange{
		ex("alice", "POST", "https://h/users/1?_method=DELETE", 200),
		ex("alice", "POST", "https://h/users/2?page=2", 200),
	})
	if report.ExercisedOps != 2 || len(report.Zombie) != 0 {
		t.Fatalf("plain override: exercised=%d zombie=%+v", report.ExercisedOps, report.Zombie)
	}
}
