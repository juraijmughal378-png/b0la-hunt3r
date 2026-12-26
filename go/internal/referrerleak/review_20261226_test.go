package referrerleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(label, method, url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200,
		URL: url, ResponseBody: body}
}

const reviewBody = `<script src="https://cdn.example.net/lib.js"></script>`

func TestReviewIdentityAndSecretPrefixes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/x?token=FAKE", reviewBody),
		reviewEx("𝐚lice", "𝐆𝐄𝐓", "https://app.example.test/x?token=FAKE", reviewBody),
		reviewEx("ᴀlice", "GET", "https://app.example.test/x?token=FAKE", reviewBody),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 || entries[0].Method != "GET" {
		t.Fatalf("twin split: %+v", entries)
	}
	for _, label := range []string{
		"whsec_abc123xyz", "npm_abc123xyz", "hf_abc123xyz",
		"pypi-abc123xyz", "xoxe-abc123xyz", "alice,bob",
		"password=hunter2x",
	} {
		entries := Analyze([]models.Exchange{
			reviewEx(label, "GET", "https://app.example.test/x?token=FAKE", reviewBody),
		})
		if len(entries) != 1 || strings.Contains(entries[0].Detail(), label) {
			t.Errorf("label %q leaked: %+v", label, entries)
		}
	}
	// Secret-shaped subresource host label / template segment.
	entries = Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/whsec_abc123xyz?token=FAKE",
			`<script src="https://whsec_abc123xyz.example.net/lib.js"></script>`),
	})
	if len(entries) != 1 || strings.Contains(entries[0].Detail(), "whsec_abc123xyz") {
		t.Errorf("host/template secret leaked: %+v", entries)
	}
	for _, seg := range []string{"usr_41", "42.json", "doc-9", "-42", "alice@localhost"} {
		entries := Analyze([]models.Exchange{
			reviewEx("alice", "GET", "https://app.example.test/"+seg+"?token=FAKE", reviewBody),
		})
		if len(entries) != 1 || strings.Contains(entries[0].Template, seg) {
			t.Errorf("segment %q leaked: %+v", seg, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/home?token=FAKE", reviewBody),
	})
	if len(entries) != 1 || entries[0].Identities[0] != "alice" || !entries[0].Loud {
		t.Fatalf("positive control: %+v", entries)
	}
}

// Punycode/fullwidth spellings of the page host are
// same-origin; a disguised sensitive parameter name
// still counts.
func TestReviewOriginAndParamSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://münchen.example.test/x?token=FAKE",
			`<script src="https://xn--mnchen-3ya.example.test/lib.js"></script>`),
		reviewEx("alice", "GET", "https://app.example.test/x?token=FAKE",
			`<script src="https://ａpp.example.test/lib.js"></script>`),
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("same-origin spelling fabricated loud: %+v", entries)
		}
	}
	entries = Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/x?𝐭oken=FAKE", reviewBody),
	})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("disguised sensitive param missed: %+v", entries)
	}
	// Homograph subresource host is cross-origin: loud stays.
	entries = Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/x?token=FAKE",
			`<script src="https://аpp.example.test/lib.js"></script>`),
	})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("homograph pooled: %+v", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/x/whsec_abc123xyz", Method: "whsec_abc123xyz",
		Verdict: VerdictSensitiveCrossOrigin, Loud: true, Hits: -3,
		Identities: []string{"alice", "alice", "whsec_abc123xyz"},
		Statuses:   []int{200, 200, 999},
		Params:     []string{"token", "token"},
		Hosts:      []string{"whsec_abc123xyz.example.net"}}
	d := e.Detail()
	if strings.Contains(d, "whsec_abc123xyz") || strings.Contains(d, "-3") ||
		strings.Count(d, "alice") != 1 || strings.Contains(d, "999") ||
		strings.Contains(d, "token, token") {
		t.Errorf("hand-built detail leaks/inflates: %s", d)
	}
	unknown := Entry{Template: "/x", Method: "GET", Verdict: "bogus", Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if strings.Contains(unknown.Detail(), "unsafe referrer policy") {
		t.Errorf("unknown verdict claimed policy: %s", unknown.Detail())
	}
}
