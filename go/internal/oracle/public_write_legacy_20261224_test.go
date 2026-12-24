package oracle

// Lane BH (2026-12-24): legacy snapshot compat for the
// AX PublicWrite split. A hand-built/legacy snapshot
// carrying PublicAccess with no SharingKnown keeps the
// old meaning (public legitimises the write); a parsed
// snapshot (SharingKnown) with PublicAccess alone is
// public-READ and a delete still confirms.
// Snapshot.PublicWrite is the single consumer rule.

import "testing"

func TestPublicWriteLegacySnapshotCompat(t *testing.T) {
	_, marker := registryWith(t, "alice")
	body := `{"id":"1","body":"` + marker + `"}`
	gone := laneASnap(404, `{"error":"not found"}`, marker)

	legacy := laneASnap(200, body, marker)
	legacy.PublicAccess = true
	legacy.PublicWriteAccess = false
	legacy.SharingKnown = false
	if !legacy.PublicWrite() {
		t.Error("legacy PublicAccess snapshot: PublicWrite()=false, want true (old meaning)")
	}
	if d := laneAWrite("DELETE", legacy, gone, 204, ""); d.Verdict != Inconclusive ||
		d.Rule != RulePublicAccess {
		t.Errorf("legacy public delete: got %s/%s, want INCONCLUSIVE/public_access",
			d.Verdict, d.Rule)
	}

	parsed := legacy
	parsed.SharingKnown = true
	if parsed.PublicWrite() {
		t.Error("parsed public-read snapshot: PublicWrite()=true, want false")
	}
	if d := laneAWrite("DELETE", parsed, gone, 204, ""); d.Verdict != Confirmed {
		t.Errorf("parsed public-read delete: got %s/%s, want CONFIRMED", d.Verdict, d.Rule)
	}

	write := parsed
	write.PublicWriteAccess = true
	if !write.PublicWrite() {
		t.Error("public-write snapshot: PublicWrite()=false, want true")
	}
	if d := laneAWrite("DELETE", write, gone, 204, ""); d.Verdict != Inconclusive ||
		d.Rule != RulePublicAccess {
		t.Errorf("public-write delete: got %s/%s, want INCONCLUSIVE/public_access",
			d.Verdict, d.Rule)
	}
}
