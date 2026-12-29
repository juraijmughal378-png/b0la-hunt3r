package rebind

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane K: bare container/actor binding names
// (team, group, project, account, customer, author,
// member, ...) rebind an object exactly like owner/parent
// when they carry a strong identifier, but only the
// owner/parent spellings were inventoried.
func TestLaneKBareBindingNames20261229(t *testing.T) {
	const uuid = "209f5b8b-b06b-4434-8a64-2b7060612186"
	fields := []string{
		"team", "group", "project", "account", "customer",
		"author", "creator", "member", "folder", "category",
		"editor", "manager", "company", "client",
	}
	for _, f := range fields {
		disc := models.Exchange{
			IdentityLabel: "bob", Method: "GET",
			URL: "https://app.example.test/api/things", Status: 200,
			ResponseBody: `{"` + f + `":"` + uuid + `"}`,
		}
		use := models.Exchange{
			IdentityLabel: "alice", Method: "POST",
			URL: "https://app.example.test/api/things", Status: 200,
			RequestBody: `{"` + f + `":"` + uuid + `"}`,
		}
		es := Analyze([]models.Exchange{disc, use})
		if len(es) != 1 || es[0].Verdict != VerdictCrossServed {
			t.Errorf("field %s: got %v, want one %s entry", f, es, VerdictCrossServed)
		}
	}
	// Positive controls: the caller's own disclosed team is
	// the ordinary shape, and a weak catalogue value under a
	// binding name is not a strong identifier.
	disc := models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/api/things", Status: 200,
		ResponseBody: `{"team":"` + uuid + `"}`,
	}
	use := models.Exchange{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/api/things", Status: 200,
		RequestBody: `{"team":"` + uuid + `"}`,
	}
	if es := Analyze([]models.Exchange{disc, use}); len(es) != 0 {
		t.Errorf("own disclosed team: got %v, want none", es)
	}
	weak := models.Exchange{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/api/things", Status: 200,
		RequestBody: `{"team":"123"}`,
	}
	if es := Analyze([]models.Exchange{weak}); len(es) != 0 {
		t.Errorf("weak team value: got %v, want none", es)
	}
}
