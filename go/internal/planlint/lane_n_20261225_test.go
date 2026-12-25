package planlint

// Lane N (2026-12-25) adversarial pins: destructive
// read legs in carrier/segment disguises, a restore leg
// aimed at a destructive action, a markerless POST/POST
// restore, and shared_with disguises (NBSP, fullwidth
// duplicate).

import "testing"

func TestLaneNDestructiveReadDisguises20261225(t *testing.T) {
	for _, rawURL := range []string{
		"https://lab.example/api/notes/1?do=delete",
		"https://lab.example/api/notes/1?_action=delete",
		"https://lab.example/api/notes/1?action[]=delete",
		"https://lab.example/api/notes/1?task=erase",
		"https://lab.example/api/notes/1/erase",
		"https://lab.example/api/notes/1/deactivate",
		"https://lab.example/api/notes/1/cancel",
		"https://lab.example/api/notes/1/refund",
	} {
		c := validRead()
		c.ReadURL = rawURL
		wantProblem(t, lintOne(t, c), SeverityError, "destructive action")
	}
	// QUERY body carrier disguises.
	c := validRead()
	c.ReadMethod = "QUERY"
	c.ReadBody = `{"do":"delete"}`
	if !HasErrors(lintOne(t, c)) {
		t.Fatal("QUERY {do:delete} read body accepted clean")
	}
	// Ordinary reads stay clean.
	c = validRead()
	c.ReadURL = "https://lab.example/api/notes/1?view=full&state=published"
	if problems := lintOne(t, c); len(problems) != 0 {
		t.Fatalf("ordinary read flagged: %+v", problems)
	}
}

func TestLaneNRestoreLeg20261225(t *testing.T) {
	// Restore aimed at a destructive action.
	w := validWrite()
	w.RestoreMethod = "POST"
	w.RestoreURL = "https://lab.example/api/notes/1/delete"
	wantProblem(t, lintOne(t, w), SeverityWarning, "restore_url targets a destructive action")

	// POST write + markerless POST restore: no canary.
	w = validWrite()
	w.WriteMethod = "POST"
	w.RestoreMethod = "POST"
	w.RestoreBody = `{"title":"x"}`
	wantProblem(t, lintOne(t, w), SeverityWarning, "does not contain {{marker}}")

	// POST write + marker POST restore stays clean, and
	// a restore-action URL is a legitimate re-plant.
	w.RestoreBody = `{"title":"{{marker}}"}`
	if problems := lintOne(t, w); len(problems) != 0 {
		t.Fatalf("marker POST restore flagged: %+v", problems)
	}
	w = validWrite()
	w.RestoreMethod = "POST"
	w.RestoreURL = "https://lab.example/api/notes/1/restore"
	if problems := lintOne(t, w); len(problems) != 0 {
		t.Fatalf("restore-action restore flagged: %+v", problems)
	}
}

func TestLaneNSharedWithDisguises20261225(t *testing.T) {
	c := validRead()
	c.SharedWith = []string{"bo\u00a0b"} // NBSP inside the label
	wantProblem(t, lintOne(t, c), SeverityError, "shared_with entries")

	c = validRead()
	c.SharedWith = []string{"bob", "ｂｏｂ"} // fullwidth duplicate
	wantProblem(t, lintOne(t, c), SeverityError, "lists an identity twice")

	c = validRead()
	c.SharedWith = []string{"bob smith", "carol"}
	if HasErrors(lintOne(t, c)) {
		t.Fatalf("ordinary shared_with flagged: %+v", lintOne(t, c))
	}
}
