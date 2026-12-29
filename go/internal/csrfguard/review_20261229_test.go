package csrfguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane U: browsers read https:host/path and
// https:/host/path as https://host/path. The slashless
// spelling collapsed to template "/" with an empty host,
// so SameSite posture pooled across origins: a strict
// cookie recorded on one host suppressed the loud verdict
// for an undefended POST to another.
func TestReview20261229SpecialSchemeSlashSpellings(t *testing.T) {
	for _, raw := range []string{
		"https:api.example.test/v1/transfer",
		"https:/api.example.test/v1/transfer",
		"https:///api.example.test/v1/transfer",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", raw, 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictNoDefence ||
			entries[0].Template != "/v1/transfer" {
			t.Fatalf("%q: %+v", raw, entries)
		}
	}
	strong := cookiePost("alice", "https:one.example.test/v1/transfer", 200)
	strong.ResponseHeaders = []models.HeaderRecord{
		setCookie(session("strict", true))}
	entries := Analyze([]models.Exchange{strong,
		cookiePost("bob", "https:two.example.test/v1/transfer", 200)})
	if len(byVerdict(entries, VerdictNoDefence)) != 1 ||
		len(byVerdict(entries, VerdictDefence)) != 1 {
		t.Fatalf("posture must not pool across slashless hosts: %+v", entries)
	}
	// Positive control: the slashless and canonical
	// spellings of one host are one origin, so posture
	// recorded on either governs both.
	same := Analyze([]models.Exchange{strong,
		cookiePost("bob", "https://one.example.test/v1/transfer", 200)})
	if len(same) != 1 || same[0].Verdict != VerdictDefence ||
		same[0].Hits != 2 {
		t.Fatalf("same host spellings must group: %+v", same)
	}
}

// 2026-12-29 lane U: wipe/purge/erase are destructive
// actions; a telemetry-shaped path naming one (in the
// path, or via a cmd/command action parameter) is not a
// low-risk beacon.
func TestReview20261229DestructiveVerbsDefeatLowRisk(t *testing.T) {
	for _, raw := range []string{
		"https://api.example.test/telemetry/wipe-account",
		"https://api.example.test/analytics/purge-users",
		"https://api.example.test/beacon/erase-data",
		"https://api.example.test/telemetry/wipeaccount",
		"https://api.example.test/analytics/events?cmd=delete-user",
		"https://api.example.test/analytics/events?command=wipe",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", raw, 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictNoDefence ||
			!entries[0].Loud {
			t.Fatalf("%q must stay loud: %+v", raw, entries)
		}
	}
	// Positive controls: plain beacons and a benign action
	// parameter stay low-risk, and a swipe gesture metric
	// is not a wipe.
	for _, raw := range []string{
		"https://api.example.test/telemetry/events",
		"https://api.example.test/analytics/events?cmd=view",
		"https://api.example.test/analytics/swipe",
		"https://api.example.test/account/logout",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", raw, 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictDefence ||
			entries[0].Loud {
			t.Fatalf("%q must stay low-risk: %+v", raw, entries)
		}
	}
}
