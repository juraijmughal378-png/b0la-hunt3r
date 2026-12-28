package zombieapi

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave Z (2026-12-28): the hyphenated spellings of the
// preprod/nonprod markers (pre-prod, non-prod) were
// missed — splitting the label on hyphens left "pre"/
// "non" and "prod", neither a marker, though the glued
// spellings counted. The hyphenated form is at least as
// common in real estates.
func TestReview20261228bHyphenatedPreprodNonProdMarkers(t *testing.T) {
	for _, host := range []string{
		"pre-prod.example.test",
		"non-prod.example.test",
		"api-pre-prod-eu.example.test",
		"api_non_prod.example.test",
		// Positive control: the glued spelling still flags.
		"preprod.example.test",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://"+host+"/users", 200, `{}`),
			ex("alice", "GET", "https://api.example.test/users", 200, `{}`),
		})
		found := false
		for _, e := range entries {
			if e.Verdict == VerdictNonProdHost {
				found = true
			}
		}
		if !found {
			t.Errorf("%s must read non-prod: %+v", host, entries)
		}
	}
	// Lookalike controls: prod/production and a word merely
	// carrying marker letters stay production.
	for _, host := range []string{
		"prod-eu.example.test",
		"production.example.test",
		"api-contest-eu.example.test",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://"+host+"/users", 200, `{}`),
			ex("alice", "GET", "https://api.example.test/users", 200, `{}`),
		})
		for _, e := range entries {
			if e.Verdict == VerdictNonProdHost {
				t.Errorf("%s must stay prod: %+v", host, entries)
			}
		}
	}
}
