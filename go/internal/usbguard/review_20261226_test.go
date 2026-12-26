package usbguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const reviewBody = `<script>navigator.usb.requestDevice({filters:[]})</script>`

func reviewEx(identity, method, url string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: 200, URL: url, ResponseBody: reviewBody}
}

// Disguised identity/method twins aggregate as one; secret,
// comma-forged and dotless-email labels never print; ID-suffix
// template segments fold; one path on two origins never pools;
// punycode/unicode spellings of one origin aggregate.
func TestReviewIdentityMethodTemplateOrigin(t *testing.T) {
	got := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/usr_41/42.json/doc-9/alice@localhost"),
		reviewEx("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "https://app.example.test/usr_41/42.json/doc-9/alice@localhost"),
	})
	if len(got) != 1 || got[0].Hits != 2 ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" ||
		got[0].Method != "GET" {
		t.Fatalf("twin split: %+v", got)
	}
	if got[0].Template != "/{id}/{id}.json/{id}/{redacted}" {
		t.Fatalf("template leak: %s", got[0].Template)
	}
	for _, label := range []string{
		"whsec_1234567890abcdef", "alice,bob", "alice@localhost",
		"password=hunter2secret", "npm_1234567890abcdef",
	} {
		entries := Analyze([]models.Exchange{
			reviewEx(label, "GET", "https://app.example.test/x"),
		})
		if len(entries) != 1 {
			t.Fatalf("label %q entries %+v", label, entries)
		}
		blob := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
		if strings.Contains(blob, label) || strings.Contains(blob, "hunter2") {
			t.Fatalf("label %q leaked: %s", label, blob)
		}
	}
	two := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://a.example.test/x"),
		reviewEx("alice", "GET", "https://b.example.test/x"),
	})
	if len(two) != 2 {
		t.Fatalf("origins pooled: %+v", two)
	}
	puny := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://xn--mnchen-3ya.example.test/x"),
		reviewEx("alice", "GET", "https://münchen.example.test/x"),
	})
	if len(puny) != 1 || puny[0].Hits != 2 {
		t.Fatalf("punycode split: %+v", puny)
	}
}

// Hand-built Detail: no secret field prints, counts clamp and
// dedupe, an unknown verdict claims neither loud nor quiet.
func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{
		Template: "/usr_41/whsec_1234567890abcdef", Method: "whsec_1234567890abcdef",
		Verdict: "bogus_verdict", Hits: -3,
		Identities: []string{"alice", "alice", "alice,bob"},
		Statuses:   []int{200, 200, 99999, -1},
		Shapes:     []string{"usb.requestDevice", "whsec_1234567890abcdef"},
	}
	d := e.Detail()
	for _, bad := range []string{"whsec_", "usr_41", "-3", "99999", "alice,bob",
		"plain http", "inventoried for review"} {
		if strings.Contains(d, bad) {
			t.Fatalf("detail contains %q: %s", bad, d)
		}
	}
	if strings.Count(d, "200") != 1 {
		t.Fatalf("statuses not deduped/filtered: %s", d)
	}
}

// Positive controls: genuine quiet and loud signals still fire
// with readable identity and shape.
func TestReviewPositiveControls(t *testing.T) {
	quiet := Analyze([]models.Exchange{reviewEx("alice", "GET", "https://app.example.test/x")})
	if len(quiet) != 1 || quiet[0].Verdict != VerdictRequestDevice || quiet[0].Loud ||
		len(quiet[0].Identities) != 1 || quiet[0].Identities[0] != "alice" ||
		!strings.Contains(quiet[0].Detail(), "usb.requestDevice") {
		t.Fatalf("quiet control: %+v", quiet)
	}
	loud := Analyze([]models.Exchange{reviewEx("alice", "GET", "http://app.example.test/x")})
	if len(loud) != 1 || loud[0].Verdict != VerdictInsecureContext || !loud[0].Loud ||
		!strings.Contains(loud[0].Detail(), "plain http") {
		t.Fatalf("loud control: %+v", loud)
	}
}
