package planlint

import "testing"

// Review 2026-12-28 second pass (wave AJ): marker and
// credential carriers the first pass did not police.
func TestReview20261228cMarkerAndCredentialCarriers(t *testing.T) {
	// {{marker}} in second_write_url is never substituted.
	c := validMarkerless()
	c.SecondWriteURL = "https://lab.example/api/BasketItems/{{marker}}"
	if !HasErrors(Lint(Plan{Checks: []Check{c}})) {
		t.Error("marker in second_write_url linted clean")
	}
	// JSON-escaped marker in write_body decodes to the
	// placeholder (read_body already judged this way).
	w := validWrite()
	w.WriteBody = `{"title":"{{mar\u006ber}}"}`
	if !HasErrors(Lint(Plan{Checks: []Check{w}})) {
		t.Error("JSON-escaped marker in write_body linted clean")
	}
	// Bare pass/pin query credentials ride every leg.
	for _, q := range []string{"?pass=hunter2xyz", "?pin=123456", "?pin_code=123456"} {
		w = validWrite()
		w.ReadURL += q
		w.WriteURL += q
		w.RestoreURL += q
		if !HasErrors(Lint(Plan{Checks: []Check{w}})) {
			t.Errorf("credential carrier %s linted clean", q)
		}
	}
	// Positive controls: ordinary shapes stay clean.
	if problems := Lint(Plan{Checks: []Check{validWrite()}}); len(problems) != 0 {
		t.Errorf("valid write flagged: %+v", problems)
	}
	if problems := Lint(Plan{Checks: []Check{validMarkerless()}}); len(problems) != 0 {
		t.Errorf("valid markerless flagged: %+v", problems)
	}
	w = validWrite()
	w.ReadURL += "?passage=1&side=left"
	w.WriteURL += "?passage=1&side=left"
	w.RestoreURL += "?passage=1&side=left"
	if problems := Lint(Plan{Checks: []Check{w}}); len(problems) != 0 {
		t.Errorf("ordinary query flagged: %+v", problems)
	}
}
