package iframesandbox

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave N audit: aggregation honesty parity —
// disguised spellings fold, secret/comma/email labels and
// credential/ID template segments never print, distinct
// origins never pool, and a hand-built entry cannot mint
// a claim or leak through Detail.
const review20261228Body = `<iframe src="https://widget.example.test/"></iframe>`

func review20261228Ex(label, method, rawURL string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200,
		URL: rawURL, ResponseBody: review20261228Body}
}

func TestReview20261228(t *testing.T) {
	// Positive control + disguised-spelling fold.
	got := Analyze([]models.Exchange{
		review20261228Ex("alice", "GET", "https://app.example.test/x"),
		review20261228Ex("𝐚𝐥𝐢𝐜𝐞", "𝐠𝐄𝐓", "https://app.example.test/x"),
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 ||
		got[0].Identities[0] != "alice" || got[0].Method != "GET" ||
		!strings.Contains(got[0].Detail(), "frames cross-origin content without a sandbox") {
		t.Fatalf("positive control / math twin split: %+v", got)
	}
	for _, label := range []string{"whsec_abc123secret", "alice,bob",
		"alice@localhost", "password=<redacted>"} {
		got := Analyze([]models.Exchange{
			review20261228Ex(label, "GET", "https://app.example.test/x")})
		if len(got) != 1 {
			t.Fatalf("label %q: %+v", label, got)
		}
		joined := strings.Join(got[0].Identities, ",") + got[0].Detail()
		for _, leak := range []string{"whsec_", "alice,bob",
			"alice@localhost", "hunter2secret"} {
			if strings.Contains(joined, leak) {
				t.Errorf("label %q leaked %q: %s", label, leak, joined)
			}
		}
	}
	// Distinct origins never pool; ID/credential segments fold.
	got = Analyze([]models.Exchange{
		review20261228Ex("alice", "GET", "https://a.example.test/usr_41/42.json"),
		review20261228Ex("bob", "GET", "https://b.example.test/usr_41/42.json"),
		review20261228Ex("alice", "GET", "https://a.example.test/doc-9/client_secret=<redacted>"),
	})
	if len(got) != 3 {
		t.Fatalf("origins pooled / entries=%d: %+v", len(got), got)
	}
	for _, e := range got {
		blob := e.Template + e.Detail()
		for _, leak := range []string{"usr_41", "42.json", "doc-9", "huntersecret"} {
			if strings.Contains(blob, leak) {
				t.Errorf("template leaked %q: %+v", leak, e)
			}
		}
		if len(e.Identities) != 1 || e.Hits != 1 {
			t.Errorf("origin hits/identities pooled: %+v", e)
		}
	}
	// Controls: one origin in punycode/unicode and
	// default-port spellings still groups; ordinary route
	// words survive templating.
	for _, pair := range [][2]string{
		{"https://xn--bcher-kva.example.test/x", "https://bücher.example.test/x"},
		{"https://a.example.test/x", "https://a.example.test:443/x"},
	} {
		got := Analyze([]models.Exchange{
			review20261228Ex("alice", "GET", pair[0]),
			review20261228Ex("bob", "GET", pair[1])})
		if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 2 {
			t.Errorf("same origin %q/%q split: %+v", pair[0], pair[1], got)
		}
	}
	got = Analyze([]models.Exchange{review20261228Ex("alice", "GET",
		"https://a.example.test/monkey=banana/password-reset")})
	if len(got) != 1 || got[0].Template != "/monkey=banana/password-reset" {
		t.Errorf("ordinary route redacted: %+v", got)
	}
	// A percent-encoded page host is the host a browser
	// resolves, not a skipped exchange.
	got = Analyze([]models.Exchange{review20261228Ex("alice", "GET",
		"https://%61.example.test/x")})
	if len(got) != 1 || got[0].Template != "/x" {
		t.Errorf("percent-host page skipped/mistemplated: %+v", got)
	}
	// Hand-built Detail: no leak, no claim, no dup/negative.
	e := Entry{Template: "/usr_41/whsec_abc123secret",
		Method: "whsec_abc123secret", Verdict: "bogus", Hits: -3,
		Identities: []string{"alice", "alice", "alice@localhost"},
		Statuses:   []int{200, 200, 99999},
		Shapes:     []string{"whsec_abc123secret"}}
	d := e.Detail()
	for _, leak := range []string{"whsec_", "usr_41", "alice@localhost",
		"-3", "99999", "frames cross-origin content without a sandbox"} {
		if strings.Contains(d, leak) {
			t.Errorf("hand-built Detail leaked/claimed %q: %s", leak, d)
		}
	}
	if strings.Count(d, "alice") != 1 {
		t.Errorf("duplicate identities in Detail: %s", d)
	}
}
