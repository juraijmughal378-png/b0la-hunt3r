package clipboardguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const reviewBody = `navigator.clipboard.writeText(document.cookie);`

func reviewEx(url, label, method string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200,
		URL: url, ResponseBody: reviewBody}
}

func TestReviewIdentityMethodOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("https://app.example.test/share", "alice", "GET"),
		reviewEx("https://app.example.test/share", "𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓"),
		reviewEx("https://other.example.test/share", "bob", "GET"),
	})
	if len(entries) != 2 {
		t.Fatalf("math twin split or origins pooled: %+v", entries)
	}
	for _, e := range entries {
		if len(e.Identities) != 1 {
			t.Fatalf("identities = %v", e.Identities)
		}
	}
}

func TestReviewSecretLabelsAndSegments(t *testing.T) {
	for _, label := range []string{
		"whsec_1234567890abcdef", "alice,bob", "alice@localhost",
		"password=hunter2secret", "",
	} {
		entries := Analyze([]models.Exchange{
			reviewEx("https://app.example.test/usr_41/42.json/doc-9/alice@localhost", label, "GET"),
		})
		if len(entries) != 1 {
			t.Fatalf("label %q entries = %+v", label, entries)
		}
		e := entries[0]
		for _, id := range e.Identities {
			if id == "" {
				t.Fatalf("empty identity recorded: %+v", e)
			}
		}
		joined := strings.Join(e.Identities, " ") + " " + e.Template + " " + e.Detail()
		for _, leak := range []string{label, "usr_41", "42.json", "doc-9", "alice@localhost"} {
			if leak != "" && strings.Contains(joined, leak) {
				t.Fatalf("label %q leaks %q: %s", label, leak, joined)
			}
		}
	}
}

func TestReviewDetailHandBuilt(t *testing.T) {
	e := Entry{Template: "/usr_41/whsec_1234567890abcdef",
		Method:  "whsec_1234567890abcdef",
		Verdict: "bogus", Hits: -3,
		Identities: []string{"alice", "alice", "alice,bob"},
		Statuses:   []int{200, 200, 99999},
		Shapes:     []string{"clipboard:writeText:cookie-source", "clipboard:writeText:cookie-source"}}
	d := e.Detail()
	for _, bad := range []string{"whsec_", "usr_41", "-3", "99999",
		"alice, alice", "execCommand"} {
		if strings.Contains(d, bad) {
			t.Fatalf("detail contains %q: %s", bad, d)
		}
	}
	good := Entry{Template: "/share", Method: "GET", Verdict: VerdictExecCommandCopy,
		Hits: 1, Identities: []string{"alice"}, Statuses: []int{200},
		Shapes: []string{"clipboard:execCommand:copy"}}
	if !strings.Contains(good.Detail(), "execCommand") {
		t.Fatalf("good detail: %s", good.Detail())
	}
}
