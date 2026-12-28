package grpcguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave S: destructive/account-control
// method verbs beyond delete/remove served to an ordinary
// identity are the same access-control signal.
func TestReview20261228SensitiveVerbs(t *testing.T) {
	for _, method := range []string{
		"PurgeUser", "DestroyAccount", "TerminateSession",
		"DeactivateUser", "DisableUser", "WipeData",
	} {
		entries := Analyze([]models.Exchange{
			reviewGRPC("alice", "POST",
				"https://api.example.test/pkg.Svc/"+method, 200),
		})
		e, ok := reviewVerdicts(entries)[VerdictSensitive]
		if !ok || !e.Loud {
			t.Errorf("%s not sensitive-loud: %+v", method, entries)
		}
	}
	// Positive control: known verb still loud.
	entries := Analyze([]models.Exchange{
		reviewGRPC("alice", "POST",
			"https://api.example.test/pkg.Svc/DeleteUser", 200),
	})
	if _, ok := reviewVerdicts(entries)[VerdictSensitive]; !ok {
		t.Fatalf("positive control lost: %+v", entries)
	}
	// Ordinary reads stay quiet inventory only.
	for _, method := range []string{"GetUser", "ListUsers", "MigrantList"} {
		entries := Analyze([]models.Exchange{
			reviewGRPC("alice", "POST",
				"https://api.example.test/pkg.Svc/"+method, 200),
		})
		if _, ok := reviewVerdicts(entries)[VerdictSensitive]; ok {
			t.Errorf("%s flagged sensitive: %+v", method, entries)
		}
	}
}
