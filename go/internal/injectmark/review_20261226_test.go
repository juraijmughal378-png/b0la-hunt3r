package injectmark

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-10 review (2026-12-26): disguised identity/method
// twins, newer secret prefixes, comma-forged labels,
// origin pooling, hand-built Detail inflation/claims.
func TestReview20261226Injectmark(t *testing.T) {
	probe := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "https://a.example.test/search?q=x%27+OR+1%3D1", Status: 500,
		ResponseBody: "You have an error in your SQL syntax near"}
	twin := probe
	twin.IdentityLabel = "𝐚𝐥𝐢𝐜𝐞" // math-bold alice
	twin.Method = "𝐆𝐄𝐓"
	entries := Analyze([]models.Exchange{probe, twin})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 1 || entries[0].Method != "GET" {
		t.Errorf("math twin split: %+v", entries)
	}
	// Same path, two origins: distinct evidence, no pooling.
	other := probe
	other.URL = "https://b.example.test/search?q=x%27+OR+1%3D1"
	if got := Analyze([]models.Exchange{probe, other}); len(got) != 2 {
		t.Errorf("origins pooled: %+v", got)
	}
	// Secret/comma labels never print.
	for _, label := range []string{"whsec_abc123secret", "hf_abc123secret",
		"npm_abc123secret", "alice,bob", "password=hunter2x"} {
		ex := probe
		ex.IdentityLabel = label
		for _, e := range Analyze([]models.Exchange{ex}) {
			joined := strings.Join(e.Identities, ",") + e.Detail()
			if strings.Contains(joined, "abc123secret") ||
				strings.Contains(joined, "alice,bob") ||
				strings.Contains(joined, "hunter2x") {
				t.Errorf("label %q leaked: %s", label, joined)
			}
		}
	}
	// Hand-built Detail: negative hits, duplicate/bogus
	// statuses, unknown verdict must not claim quiet.
	d := Entry{Template: "/x", Method: "GET", Verdict: "bogus",
		Hits: -3, Statuses: []int{200, 200, 99999},
		Identities: []string{"alice", "alice"}}.Detail()
	if strings.Contains(d, "-3") || strings.Contains(d, "99999") ||
		strings.Count(d, "200") > 1 ||
		strings.Contains(d, "validation working") {
		t.Errorf("hand-built Detail inflated/claimed: %s", d)
	}
	// Positive control: genuine probe+error still loud.
	if len(entries) == 1 && !entries[0].Loud {
		t.Errorf("positive control lost: %+v", entries)
	}
}
