package targetblank

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewPage(label, method, url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200,
		URL: url, ResponseBody: body}
}

const reviewBody = `<a href="https://evil.example.test/x" target="_blank">x</a>`

func TestReviewIdentityMethodTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://app.example.test/x", reviewBody),
		reviewPage("𝐚lice", "𝐆𝐄𝐓", "https://app.example.test/x", reviewBody),
		reviewPage("ᴀlice", "GET", "https://app.example.test/x", reviewBody),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 || entries[0].Method != "GET" {
		t.Fatalf("twin split: %+v", entries)
	}
	for _, label := range []string{
		"whsec_abc123xyz", "npm_abc123xyz", "alice,bob",
		"password=hunter2x", "alice@localhost",
	} {
		entries := Analyze([]models.Exchange{
			reviewPage(label, "GET", "https://app.example.test/x", reviewBody),
		})
		if len(entries) != 1 || strings.Contains(entries[0].Detail(), label) {
			t.Errorf("label %q leaked: %+v", label, entries)
		}
	}
	for _, seg := range []string{"usr_41", "42.json", "doc-9", "-42", "alice@localhost", "whsec_abc123xyz"} {
		entries := Analyze([]models.Exchange{
			reviewPage("alice", "GET", "https://app.example.test/"+seg, reviewBody),
		})
		if len(entries) != 1 || strings.Contains(entries[0].Template, seg) {
			t.Errorf("segment %q leaked: %+v", seg, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://app.example.test/home", reviewBody),
	})
	if len(entries) != 1 || entries[0].Identities[0] != "alice" ||
		entries[0].Template != "/home" || !entries[0].Loud {
		t.Fatalf("positive control: %+v", entries)
	}
}

// Punycode/fullwidth spellings of the page host are
// same-origin in a browser and must not fabricate the
// loud cross-origin verdict.
func TestReviewOriginSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://münchen.example.test/x",
			`<a href="https://xn--mnchen-3ya.example.test/y" target="_blank">x</a>`),
		reviewPage("alice", "GET", "https://app.example.test/x",
			`<a href="https://ａpp.example.test/y" target="_blank">x</a>`),
	})
	for _, e := range entries {
		if e.Loud || e.Verdict == VerdictCrossOriginNoRel {
			t.Fatalf("same-origin spelling fabricated loud: %+v", entries)
		}
	}
	// Homograph host is cross-origin and must stay loud.
	entries = Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://app.example.test/x",
			`<a href="https://аpp.example.test/y" target="_blank">x</a>`),
	})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("homograph pooled: %+v", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/x/whsec_abc123xyz", Method: "whsec_abc123xyz",
		Verdict: VerdictCrossOriginNoRel, Loud: true, Hits: -3,
		Identities: []string{"alice", "alice", "whsec_abc123xyz"},
		Statuses:   []int{200, 200, 999},
		Shapes:     []string{"whsec_abc123xyz"}}
	d := e.Detail()
	if strings.Contains(d, "whsec_abc123xyz") || strings.Contains(d, "-3") ||
		strings.Count(d, "alice") != 1 || strings.Contains(d, "999") {
		t.Errorf("hand-built detail leaks/inflates: %s", d)
	}
	unknown := Entry{Template: "/x", Method: "GET", Verdict: "bogus", Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if strings.Contains(unknown.Detail(), "good shape") {
		t.Errorf("unknown verdict claimed protected: %s", unknown.Detail())
	}
}
