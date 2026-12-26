package notificationguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReviewIdentityMethodOriginTemplate(t *testing.T) {
	body := `<script>Notification.requestPermission()</script>`
	mk := func(id, method, rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200, URL: rawURL, ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "GET", "https://app.example.test/usr_41/alerts"),
		mk("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "https://app.example.test/doc-9/alerts"),
		mk("whsec_"+"x9zz", "GET", "https://other.example.test/usr_41/alerts"),
		mk("alice,bob", "GET", "https://app.example.test/usr_41/alerts"),
		mk("alice@localhost", "GET", "https://app.example.test/usr_41/alerts"),
	})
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
		if e.Verdict != VerdictRequestPermission || e.Loud {
			t.Fatalf("positive control lost: %+v", e)
		}
	}
}

func TestReviewFullwidthLocalhostNotLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://ｌocalhost:3000/alerts", `<script>Notification.requestPermission()</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictRequestPermission || entries[0].Loud {
		t.Fatalf("entries = %+v, want quiet request-permission on loopback", entries)
	}
	// Positive control: plain http non-loopback stays loud.
	entries = Analyze([]models.Exchange{
		page("http://app.example.test/alerts", `<script>Notification.requestPermission()</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInsecureContext || !entries[0].Loud {
		t.Fatalf("positive control lost: %+v", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{
		Template: "/usr_41/" + "whsec_" + "x9zz", Method: "whsec_" + "x9zz",
		Verdict: "bogus", Hits: -3,
		Identities: []string{"alice", "alice", "alice,bob"},
		Statuses:   []int{200, 200, 99999},
		Shapes:     []string{"Notification:requestPermission", "whsec_" + "x9zz"},
	}.Detail()
	for _, leak := range []string{"whsec_", "usr_41", "alice,bob", "-3", "99999", "shows a notification"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built Detail leaks/claims %q: %s", leak, d)
		}
	}
	if strings.Count(d, "alice") != 1 || strings.Count(d, "200") != 1 {
		t.Fatalf("hand-built Detail inflates duplicates: %s", d)
	}
}
