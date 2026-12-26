package jslib

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: disguised library spellings,
// identity/method/template leakage and hand-built Detail.

func TestReviewDisguisedLibrary(t *testing.T) {
	// A lookalike filename is a different file, not the
	// library: folding it would fabricate the signal
	// (existing hardening pin, kept).
	for _, src := range []string{
		"https://cdn.example.test/𝐣𝐪𝐮𝐞𝐫𝐲-1.2.3.min.js",
		"https://cdn.example.test/jquery-１.2.3.min.js",
		"https://cdn.example.test/ⓙquery-1.2.3.min.js",
	} {
		if entries := Analyze([]models.Exchange{page(script(src))}); len(entries) != 0 {
			t.Errorf("src %q fabricated: %+v", src, entries)
		}
	}
	// Positive controls: plain outdated loud, current quiet.
	entries := Analyze([]models.Exchange{page(script("https://cdn.example.test/jquery-1.2.3.min.js"))})
	if len(entries) != 1 || !entries[0].Loud {
		t.Errorf("outdated control: %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(script("https://cdn.example.test/jquery-3.7.1.min.js"))})
	if len(entries) != 1 || entries[0].Loud {
		t.Errorf("current control: %+v", entries)
	}
}

func TestReviewIdentityMethodTemplateLeaks(t *testing.T) {
	body := script("https://cdn.example.test/jquery-1.2.3.min.js")
	mk := func(id, method, url string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200, URL: url, ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "GET", "https://app.example.test/usr_41/page"),
		mk("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "https://app.example.test/usr_42/page"),
		mk("whsec_abc123secret", "GET", "https://app.example.test/42.json/page"),
		mk("alice,bob", "GET", "https://app.example.test/-42/page"),
		mk("alice@localhost", "GET", "https://app.example.test/alice@localhost/page"),
		mk("password=hunter2secret", "GET", "https://app.example.test/whsec_abc123secret/page"),
	})
	joined := ""
	for _, e := range entries {
		joined += e.Template + "|" + e.Method + "|" + strings.Join(e.Identities, ",") + "|" + e.Detail() + "\n"
	}
	for _, leak := range []string{"whsec_", "alice,bob", "alice@localhost", "hunter2secret", "usr_41", "usr_42", "42.json", "-42", "𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓"} {
		if strings.Contains(joined, leak) {
			t.Errorf("leak %q in:\n%s", leak, joined)
		}
	}
	// Math twin aggregates with alice; every ID-shaped
	// template collapses to one entry.
	if len(entries) != 1 || entries[0].Hits != 6 ||
		len(entries[0].Identities) != 2 || entries[0].Method != "GET" {
		t.Errorf("aggregation: %+v", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/whsec_abc123secret", Method: "whsec_abc123secret",
		Verdict: "bogus", Hits: -3,
		Identities: []string{"alice", "alice", "whsec_abc123secret"},
		Statuses:   []int{200, 200, -1, 9999},
		Libraries:  []string{"jquery@1.2.3", "jquery@1.2.3"}}
	d := e.Detail()
	for _, bad := range []string{"whsec_", "-3", "9999", "at or above"} {
		if strings.Contains(d, bad) {
			t.Errorf("Detail contains %q: %s", bad, d)
		}
	}
	if strings.Count(d, "alice") != 1 || strings.Count(d, "jquery@1.2.3") != 1 {
		t.Errorf("Detail duplicates: %s", d)
	}
	// Positive control: genuine loud entry still claims.
	e = Entry{Template: "/page", Method: "GET", Verdict: VerdictOutdatedVulnerable,
		Hits: 2, Identities: []string{"alice"}, Statuses: []int{200},
		Libraries: []string{"jquery@1.2.3"}}
	if d = e.Detail(); !strings.Contains(d, "below known-fixed") || !strings.Contains(d, "2 hit") {
		t.Errorf("control Detail: %s", d)
	}
}
