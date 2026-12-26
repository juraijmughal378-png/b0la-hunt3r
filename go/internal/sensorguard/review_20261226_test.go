package sensorguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const reviewBody = `<script>new Accelerometer()</script>`

func reviewEx(label, method, url string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200, URL: url, ResponseBody: reviewBody}
}

func TestReviewIdentityAndOrigin(t *testing.T) {
	// Math-bold twin is one identity; secret/comma/dotless
	// labels never print.
	got := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/x"),
		reviewEx("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "https://app.example.test/x"),
		reviewEx("whsec_abc123secret", "GET", "https://app.example.test/x"),
		reviewEx("alice,bob", "GET", "https://app.example.test/x"),
		reviewEx("alice@localhost", "GET", "https://app.example.test/x"),
		reviewEx("password=hunter2x", "GET", "https://app.example.test/x"),
	})
	if len(got) != 1 {
		t.Fatalf("entries=%+v", got)
	}
	d := got[0].Detail()
	for _, leak := range []string{"whsec_", "alice,bob", "alice@localhost", "hunter2x", "𝐚"} {
		if strings.Contains(d, leak) || strings.Contains(strings.Join(got[0].Identities, ","), leak) {
			t.Errorf("leak %q in %q ids=%v", leak, d, got[0].Identities)
		}
	}
	alice := 0
	for _, id := range got[0].Identities {
		if id == "alice" {
			alice++
		}
	}
	if alice != 1 {
		t.Errorf("alice identities=%v", got[0].Identities)
	}
	// Same path, two origins: separate entries.
	got = Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://one.example.test/x"),
		reviewEx("bob", "GET", "https://two.example.test/x"),
	})
	if len(got) != 2 {
		t.Errorf("origin pooling: %+v", got)
	}
	// Fullwidth localhost over http is loopback: quiet.
	got = Analyze([]models.Exchange{reviewEx("alice", "GET", "http://ｌocalhost:3000/x")})
	for _, e := range got {
		if e.Loud {
			t.Errorf("fullwidth loopback loud: %+v", e)
		}
	}
	if len(got) == 0 {
		t.Errorf("loopback entry missing")
	}
	// Positive control: genuine http still loud.
	got = Analyze([]models.Exchange{reviewEx("alice", "GET", "http://app.example.test/x")})
	if len(got) != 1 || !got[0].Loud {
		t.Errorf("control: %+v", got)
	}
}

func TestReviewTemplateAndDetail(t *testing.T) {
	got := Analyze([]models.Exchange{reviewEx("alice", "GET",
		"https://app.example.test/usr_41/42.json/doc-9/alice@localhost/whsec_abc123")})
	if len(got) != 1 {
		t.Fatalf("entries=%+v", got)
	}
	for _, leak := range []string{"usr_41", "42.json", "doc-9", "alice@localhost", "whsec_"} {
		if strings.Contains(got[0].Template, leak) {
			t.Errorf("template leak %q: %s", leak, got[0].Template)
		}
	}
	// Hand-built Detail: no secret, no negative/dup/bogus,
	// unknown verdict makes no sensor claim.
	e := Entry{Template: "/usr_41/whsec_abc123", Method: "whsec_abc123",
		Verdict: "bogus_verdict", Hits: -3,
		Identities: []string{"alice", "alice", "whsec_abc123"},
		Statuses:   []int{200, 200, 99999, -1},
		Shapes:     []string{"new Accelerometer", "new Accelerometer", "whsec_abc123"}}
	d := e.Detail()
	for _, leak := range []string{"whsec_", "usr_41", "-3", "99999", "uses Generic Sensors"} {
		if strings.Contains(d, leak) {
			t.Errorf("detail leak/claim %q: %s", leak, d)
		}
	}
	if strings.Count(d, "alice") != 1 || strings.Count(d, "200") != 1 {
		t.Errorf("detail dup: %s", d)
	}
}
