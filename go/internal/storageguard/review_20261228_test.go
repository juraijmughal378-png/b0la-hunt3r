package storageguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: delete / Reflect.deleteProperty on a
// storage object removes the named key (the Web Storage
// named-property deleter), exactly like removeItem, but
// neither spelling was inventoried at all: a body whose
// only storage operation was a delete produced no entry.
func TestReview28DeleteKeyInventoried(t *testing.T) {
	review28 := func(body string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/x", ResponseBody: body,
		}})
	}
	for name, body := range map[string]string{
		"delete property":   `delete localStorage.token;`,
		"delete bracket":    `delete localStorage["refresh-token"];`,
		"delete qualified":  `delete window.localStorage.token;`,
		"delete alias":      `const s = localStorage; delete s.token;`,
		"delete paren":      `delete (localStorage.token);`,
		"reflect delete":    `Reflect.deleteProperty(localStorage, "token");`,
		"reflect qualified": `window.Reflect.deleteProperty(sessionStorage, "theme");`,
	} {
		got := review28(body)
		if len(got) != 1 || got[0].Verdict != VerdictStorageUse ||
			got[0].Loud || got[0].Hits != 1 ||
			len(got[0].Shapes) != 1 ||
			!strings.Contains(got[0].Shapes[0], ":delete") {
			t.Errorf("%s: got %+v, want one quiet delete use entry", name, got)
		}
	}
	// The sensitive category is recorded for a delete,
	// like removeItem, without the key name itself.
	got := review28(`delete localStorage.token;`)
	if len(got) == 1 && (got[0].Shapes[0] != "localStorage:delete:token-key" ||
		strings.Contains(got[0].Detail(), "localStorage.token")) {
		t.Errorf("delete shape/detail: %+v %q", got, got[0].Detail())
	}
	// Dynamic key: still a delete use, key unknown.
	got = review28(`delete localStorage[name];`)
	if len(got) != 1 || got[0].Shapes[0] != "localStorage:delete:dynamic-key" {
		t.Errorf("dynamic delete: %+v", got)
	}
	// Positive controls: known loud stays loud, known
	// quiet stays quiet, inert deletes stay silent.
	got = review28(`localStorage.setItem("token", v);`)
	if len(got) != 1 || !got[0].Loud ||
		got[0].Verdict != VerdictLocalSensitiveKey {
		t.Errorf("loud control broken: %+v", got)
	}
	got = review28(`localStorage.removeItem("token");`)
	if len(got) != 1 || got[0].Loud ||
		got[0].Shapes[0] != "localStorage:removeItem:token-key" {
		t.Errorf("quiet control broken: %+v", got)
	}
	for name, body := range map[string]string{
		"delete member":     `delete localStorage.setItem; delete localStorage.length;`,
		"delete unknown":    `delete foo.token;`,
		"delete bare":       `delete localStorage;`,
		"member delete":     `foo.delete(localStorage.token);`,
		"shadowed receiver": `const localStorage = {}; delete localStorage.token;`,
		"reflect unknown":   `Reflect.deleteProperty(foo, "token");`,
		"object deleteProp": `Object.deleteProperty(localStorage, "token");`,
		"quoted delete":     "`delete localStorage.token;`",
		"comment delete":    `// delete localStorage.token;`,
	} {
		if got := review28(body); len(got) != 0 {
			t.Errorf("%s: got %+v, want no entries", name, got)
		}
	}
}
