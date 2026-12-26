package smuggleguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(label, method, url string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200, URL: url,
		RequestHeaders:  hdr("content-length", "transfer-encoding"),
		ResponseHeaders: hdr()}
}

func TestReviewIdentityAndTemplate(t *testing.T) {
	got := Analyze([]models.Exchange{
		reviewEx("alice", "POST", "https://app.example.test/submit"),
		reviewEx("𝐚𝐥𝐢𝐜𝐞", "𝐏𝐎𝐒𝐓", "https://app.example.test/submit"),
		reviewEx("whsec_abc123secret", "POST", "https://app.example.test/submit"),
		reviewEx("alice,bob", "POST", "https://app.example.test/submit"),
		reviewEx("alice@localhost", "POST", "https://app.example.test/submit"),
		reviewEx("password=hunter2x", "POST", "https://app.example.test/submit"),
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
	got = Analyze([]models.Exchange{reviewEx("alice", "POST",
		"https://app.example.test/usr_41/42.json/doc-9/alice@localhost/whsec_abc123")})
	if len(got) != 1 {
		t.Fatalf("entries=%+v", got)
	}
	for _, leak := range []string{"usr_41", "42.json", "doc-9", "alice@localhost", "whsec_"} {
		if strings.Contains(got[0].Template, leak) {
			t.Errorf("template leak %q: %s", leak, got[0].Template)
		}
	}
	// Positive control.
	got = Analyze([]models.Exchange{reviewEx("alice", "POST", "https://app.example.test/submit")})
	if len(got) != 1 || got[0].Verdict != VerdictCLTEBothServed || !got[0].Loud {
		t.Errorf("control: %+v", got)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/usr_41/whsec_abc123", Method: "whsec_abc123",
		Verdict: "bogus_verdict", Hits: -3,
		Identities: []string{"alice", "alice", "whsec_abc123"},
		Statuses:   []int{200, 200, 99999, -1},
		Headers:    []string{"transfer-encoding", "transfer-encoding", "whsec_abc123"}}
	d := e.Detail()
	for _, leak := range []string{"whsec_", "usr_41", "-3", "99999", "chunked"} {
		if strings.Contains(d, leak) {
			t.Errorf("detail leak/claim %q: %s", leak, d)
		}
	}
	if strings.Count(d, "alice") != 1 || strings.Count(d, "200") != 1 {
		t.Errorf("detail dup: %s", d)
	}
}
