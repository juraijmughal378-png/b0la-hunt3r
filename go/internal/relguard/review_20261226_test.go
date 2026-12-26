package relguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewPage(label, method, url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200,
		URL: url, ResponseBody: body}
}

const reviewBody = `<link rel="preconnect" href="https://fonts.example.test">`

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
	// Positive control.
	entries = Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://app.example.test/home", reviewBody),
	})
	if len(entries) != 1 || entries[0].Identities[0] != "alice" ||
		entries[0].Template != "/home" {
		t.Fatalf("positive control: %+v", entries)
	}
}

// Punycode/fullwidth spellings of the page host are the
// same origin in a browser; fullwidth loopback is
// loopback. Neither may fabricate a cross-origin or
// loud signal.
func TestReviewOriginSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://münchen.example.test/x",
			`<link rel="preconnect" href="https://xn--mnchen-3ya.example.test">`+
				`<link rel="preload" as="script" href="https://xn--mnchen-3ya.example.test/a.js">`),
		reviewPage("alice", "GET", "https://app.example.test/x",
			`<link rel="preconnect" href="https://ａpp.example.test">`),
		reviewPage("alice", "GET", "https://app.example.test/x",
			`<link rel="preload" as="script" href="http://ｌocalhost:3000/a.js">`+
				`<link rel="alternate" hreflang="de" href="http://ｌocalhost:3000/de">`),
	})
	for _, e := range entries {
		// A loopback http preload may still inventory
		// quietly as cross-origin; it must not fabricate
		// the loud verdict or an hreflang downgrade.
		if e.Loud || e.Verdict == VerdictAlternateHreflangHTTP ||
			e.Verdict == VerdictResourceHintCrossOrigin {
			t.Fatalf("same-origin/loopback spelling fabricated: %+v", entries)
		}
	}
	// Positive control: genuine cross-origin still fires.
	entries = Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://app.example.test/x", reviewBody),
	})
	if len(entries) != 1 {
		t.Fatalf("positive control: %+v", entries)
	}
	// Homograph host is a different origin and must fire.
	entries = Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https://app.example.test/x",
			`<link rel="preconnect" href="https://аpp.example.test">`),
	})
	if len(entries) != 1 {
		t.Fatalf("homograph pooled: %+v", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/x/whsec_abc123xyz", Method: "whsec_abc123xyz",
		Verdict: VerdictHTTPCodePreload, Loud: true, Hits: -3,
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
	if strings.Contains(unknown.Detail(), "preloads cross-origin") {
		t.Errorf("unknown verdict claimed preload: %s", unknown.Detail())
	}
}
