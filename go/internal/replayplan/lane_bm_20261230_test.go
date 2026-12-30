package replayplan

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BM 2026-12-30, wave 9 second pass (plan safety,
// destructive carriers): cleanDraftURL stripped only
// _method/action/query carriers, so the other tunnel
// spellings mutation already treats as destructive
// (method=, method_override=, x-*-method-override=,
// _method[]=) and action carriers (verb/op/cmd/...=delete)
// rode verbatim into every drafted check — including the
// read leg, which a tunnelling stack would execute as
// DELETE. Matrix-parameter carriers (;_method=DELETE on a
// path segment) rode too: the matrix strip only knew
// credential names.
func TestLaneBM20261230DraftStripsDestructiveCarriers(t *testing.T) {
	for _, carrier := range []string{
		"method=DELETE", "_method[]=DELETE",
		"method_override=DELETE", "http_method_override=DELETE",
		"x-http-method-override=DELETE", "x-method-override=DELETE",
		"x-http-method=DELETE", "x-method=DELETE",
		"x-original-method=DELETE", "override-method=DELETE",
		"verb=delete", "op=delete", "cmd=destroy",
		"command=delete", "operation=delete", "intent=delete",
		"do=delete", "task=delete", "type=delete", "kind=delete",
	} {
		checks := Draft([]models.Exchange{
			owner("GET", "https://lab.example/notes/42?"+carrier+"&view=full"),
		}, "alice")
		if len(checks) != 4 {
			t.Fatalf("?%s drafted %d checks, want 4", carrier, len(checks))
		}
		for _, c := range checks {
			urls := c.ReadURL + " " + c.WriteURL + " " + c.RestoreURL
			if strings.Contains(urls, carrier) {
				t.Errorf("?%s carrier rode into draft: %+v", carrier, c)
			}
			if !strings.Contains(c.ReadURL, "view=full") {
				t.Errorf("?%s: ordinary view param dropped: %+v", carrier, c)
			}
		}
	}
	for _, raw := range []string{
		"https://lab.example/notes;_method=DELETE/42",
		"https://lab.example/notes;method=DELETE/42",
		"https://lab.example/notes;action=delete/42",
		"https://lab.example/notes;verb=delete/42",
	} {
		checks := Draft([]models.Exchange{owner("GET", raw)}, "alice")
		if len(checks) != 4 {
			t.Fatalf("%s drafted %d checks, want 4", raw, len(checks))
		}
		for _, c := range checks {
			urls := strings.ToLower(c.ReadURL + " " + c.WriteURL + " " + c.RestoreURL)
			if strings.Contains(urls, "delete") || strings.Contains(urls, "_method") {
				t.Errorf("matrix carrier rode into draft: %+v", c)
			}
		}
	}
	// Positive control: benign parameters that merely
	// resemble carriers stay, so the drafted request is
	// still the recorded one.
	checks := Draft([]models.Exchange{
		owner("GET", "https://lab.example/notes/42?type=note&view=full"),
	}, "alice")
	if len(checks) != 4 {
		t.Fatalf("benign control drafted %d checks, want 4", len(checks))
	}
	for _, c := range checks {
		if !strings.Contains(c.ReadURL, "type=note") ||
			!strings.Contains(c.ReadURL, "view=full") {
			t.Errorf("benign params dropped: %+v", c)
		}
	}
}
