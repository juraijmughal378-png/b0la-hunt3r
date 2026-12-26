package metarefresh

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReviewIdentityMethodOriginTemplate(t *testing.T) {
	body := `<meta http-equiv="refresh" content="5; url=https://evil.example.test/">`
	mk := func(id, method, rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200, URL: rawURL, ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "GET", "https://app.example.test/usr_41/landing"),
		mk("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "https://app.example.test/doc-9/landing"),
		mk("whsec_"+"x9zz", "GET", "https://other.example.test/usr_41/landing"),
		mk("alice,bob", "GET", "https://app.example.test/usr_41/landing"),
		mk("alice@localhost", "GET", "https://app.example.test/usr_41/landing"),
	})
	// Two origins must not pool; math twins aggregate.
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2 (one per origin)", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Template, "usr_41") || strings.Contains(e.Template, "doc-9") {
			t.Fatalf("template leaks ID segment: %q", e.Template)
		}
		joined := strings.Join(e.Identities, ",")
		if strings.Contains(joined, "whsec_") || strings.Contains(joined, "alice,bob") ||
			strings.Contains(joined, "alice@localhost") {
			t.Fatalf("identity leak: %v", e.Identities)
		}
	}
	// Positive control: genuine cross-origin still loud.
	if !entries[0].Loud || entries[0].Verdict != VerdictCrossOriginTarget {
		t.Fatalf("positive control lost: %+v", entries[0])
	}
}

func TestReviewIDNATargetNotCrossOrigin(t *testing.T) {
	for _, target := range []string{
		"https://ａpp.example.test/home",
		"https://xn--bcher-kva.example.test/home",
	} {
		pageURL := "https://app.example.test/landing"
		if strings.Contains(target, "xn--") {
			pageURL = "https://bücher.example.test/landing"
		}
		entries := Analyze([]models.Exchange{
			page(pageURL, `<meta http-equiv="refresh" content="5; url=`+target+`">`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget || entries[0].Loud {
			t.Fatalf("target %s: entries = %+v, want quiet same-origin", target, entries)
		}
	}
	// Homograph host stays cross-origin.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="5; url=https://аpp.example.test/home">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginTarget {
		t.Fatalf("homograph: entries = %+v, want cross-origin", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{
		Template: "/usr_41/" + "whsec_" + "x9zz", Method: "whsec_" + "x9zz",
		Verdict: "bogus", Hits: -3,
		Identities: []string{"alice", "alice", "alice,bob"},
		Statuses:   []int{200, 200, 99999},
		Shapes:     []string{"delay=5:cross-origin", "whsec_" + "x9zz"},
	}.Detail()
	for _, leak := range []string{"whsec_", "usr_41", "alice,bob", "-3", "99999", "same-origin meta refresh"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built Detail leaks/claims %q: %s", leak, d)
		}
	}
	if strings.Count(d, "alice") != 1 || strings.Count(d, "200") != 1 {
		t.Fatalf("hand-built Detail inflates duplicates: %s", d)
	}
}
