package labplan

import "testing"

// Review 2026-12-28 second pass (wave AJ): privilege
// field spellings camelCase word-splitting cannot
// separate (superUser -> super+user) and plain
// owner/tenant/staff assignments validated clean.
func TestReview20261228cPrivilegeBodySpellings(t *testing.T) {
	for _, body := range []string{
		`{"title":"canary {{marker}}","superUser":true}`,
		`{"title":"canary {{marker}}","tenant_id":7}`,
		`{"title":"canary {{marker}}","owner":7}`,
		`{"title":"canary {{marker}}","group_id":3}`,
		`{"title":"canary {{marker}}","staff":true}`,
	} {
		r := Recipes()[0]
		r.CreateBodyTemplate = body
		if problems := Validate(r); len(problems) == 0 {
			t.Errorf("privilege body %s validated clean", body)
		}
	}
	// Positive controls: shipped recipes stay clean.
	for _, r := range Recipes() {
		if problems := Validate(r); len(problems) != 0 {
			t.Errorf("shipped recipe %s flagged: %v", r.Name, problems)
		}
	}
}

// A {{marker}} in a write-check name leaks the canary
// into rendered labels; ANSI escapes in notes forge
// rendered text. Lab/name were policed, these were not.
func TestReview20261228cWriteCheckNameAndNotes(t *testing.T) {
	r := Recipes()[0]
	r.WriteChecks[0].Name = "probe {{marker}}"
	if problems := Validate(r); len(problems) == 0 {
		t.Error("marker in write check name validated clean")
	}
	r = Recipes()[0]
	r.Notes = "verify first \x1b[31mRED\x1b[0m"
	if problems := Validate(r); len(problems) == 0 {
		t.Error("ANSI escape in notes validated clean")
	}
	// Positive control: plain multi-line notes are fine.
	r = Recipes()[0]
	r.Notes = "line one\nline two"
	if problems := Validate(r); len(problems) != 0 {
		t.Errorf("plain notes flagged: %v", problems)
	}
}
