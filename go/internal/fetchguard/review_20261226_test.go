package fetchguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(label, method, rawURL string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200,
		URL: rawURL, ResponseBody: `<script>fetch("/api/me")</script>`}
}

func TestReviewLabelsMethodTemplateOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/usr_41/42.json"),
		reviewEx("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "https://app.example.test/usr_99/43.json"),
		reviewEx("whsec_abc123secret", "GET", "https://app.example.test/doc-9"),
		reviewEx("alice,bob", "GET", "https://app.example.test/alice@localhost"),
		reviewEx("password=hunter2secret", "GET", "https://other.example.test/usr_41/42.json"),
	})
	for _, e := range entries {
		blob := e.Template + e.Method + strings.Join(e.Identities, ",") + e.Detail()
		for _, leak := range []string{"whsec_", "alice,bob", "hunter2secret",
			"usr_41", "usr_99", "42.json", "doc-9", "alice@localhost"} {
			if strings.Contains(blob, leak) {
				t.Errorf("leak %q in %+v detail %s", leak, e, e.Detail())
			}
		}
	}
	// Math twin aggregates with alice on one origin; the
	// other origin must not pool into the same entry.
	var aliceEntries, total int
	for _, e := range entries {
		total += e.Hits
		for _, id := range e.Identities {
			if id == "alice" {
				aliceEntries++
				if e.Hits != 2 {
					t.Errorf("alice entry hits=%d want 2: %+v", e.Hits, e)
				}
			}
		}
	}
	if aliceEntries != 1 || total != 5 {
		t.Errorf("aliceEntries=%d total=%d entries=%+v", aliceEntries, total, entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/usr_41/whsec_abc123secret", Method: "whsec_abc123secret",
		Verdict: "bogus", Hits: -3, Statuses: []int{200, 200, 99999},
		Identities: []string{"alice", "alice", "alice,bob"},
		Shapes:     []string{"whsec_abc123secret"}}
	d := e.Detail()
	for _, leak := range []string{"whsec_", "usr_41", "alice,bob", "-3", "99999",
		"same-origin target"} {
		if strings.Contains(d, leak) {
			t.Errorf("detail leak/claim %q: %s", leak, d)
		}
	}
	if strings.Count(d, "alice") != 1 {
		t.Errorf("duplicate identities in detail: %s", d)
	}
}

func TestReviewPunycodeSameOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://münchen.example.test/a",
			ResponseBody: `<script>fetch("https://xn--mnchen-3ya.example.test/api", {credentials:"include"})</script>`},
		// Positive control: genuinely cross-origin stays loud.
		page("https://app.example.test/a",
			`<script>fetch("https://api.other.example.test/me", {credentials:"include"})</script>`),
	})
	by := verdicts(entries)
	if e := by[VerdictCredentialedCrossOrigin]; e.Hits != 1 {
		t.Errorf("punycode spelling fabricated loud: %+v", entries)
	}
	if e := by[VerdictSameOrigin]; e.Hits != 1 {
		t.Errorf("same-origin punycode not quiet: %+v", entries)
	}
}
