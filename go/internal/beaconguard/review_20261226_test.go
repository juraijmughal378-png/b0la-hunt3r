package beaconguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(label, method, rawURL string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200,
		URL: rawURL, ResponseBody: `<script>navigator.sendBeacon("/collect", payload)</script>`}
}

// Disguised identity/method twins aggregate; secret,
// comma-forged, dotless-email and credential-pair labels
// redact; ID-suffix/email template segments fold; the
// same path on two origins does not pool, while punycode
// and unicode spellings of one origin do and a homoglyph
// host stays distinct.
func TestReview20261226Aggregation(t *testing.T) {
	secret := "whsec_" + "0123456789abcdef"
	got := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/usr_41/42.json"),
		reviewEx("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "https://app.example.test/doc-9/7.json"),
		reviewEx(secret, "GET", "https://app.example.test/x"),
		reviewEx("alice,bob", "GET", "https://app.example.test/x"),
		reviewEx("alice@localhost", "GET", "https://app.example.test/x"),
		reviewEx("password=hunter2x", "GET", "https://app.example.test/x"),
		reviewEx("", "GET", "https://app.example.test/x"),
		reviewEx("alice", "GET", "https://app.example.test/alice@localhost"),
	})
	var main *Entry
	for i := range got {
		if got[i].Template == "/{id}/{id}.json" {
			main = &got[i]
		}
		for _, leak := range []string{secret, "alice,bob", "alice@localhost", "hunter2x", "usr_41", "doc-9"} {
			if strings.Contains(got[i].Detail(), leak) ||
				strings.Contains(got[i].Template, leak) {
				t.Errorf("leak %q in %+v / %s", leak, got[i], got[i].Detail())
			}
		}
		for _, id := range got[i].Identities {
			if id == "" {
				t.Errorf("empty identity listed: %+v", got[i])
			}
		}
	}
	if main == nil || main.Hits != 2 || len(main.Identities) != 1 ||
		main.Identities[0] != "alice" || main.Method != "GET" {
		t.Fatalf("twin aggregation: %+v", got)
	}
	// Origin scoping: same path, two hosts = two entries;
	// punycode/unicode one origin = one; homoglyph distinct.
	two := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://one.example.test/x"),
		reviewEx("bob", "GET", "https://two.example.test/x"),
	})
	if len(two) != 2 {
		t.Fatalf("origin pooling fabricated one entry: %+v", two)
	}
	one := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://xn--bcher-kva.example.test/x"),
		reviewEx("alice", "GET", "https://bücher.example.test/x"),
	})
	if len(one) != 1 || one[0].Hits != 2 {
		t.Fatalf("punycode/unicode split one origin: %+v", one)
	}
	homo := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/x"),
		reviewEx("alice", "GET", "https://аpp.example.test/x"),
	})
	if len(homo) != 2 {
		t.Fatalf("homoglyph host pooled with Latin host: %+v", homo)
	}
}

// Hand-built Detail: secret fields scrub, counts clamp,
// duplicates/bogus statuses drop, unknown verdict is
// unjudged — never a judged shape claim.
func TestReview20261226HandBuiltDetail(t *testing.T) {
	secret := "whsec_" + "0123456789abcdef"
	e := Entry{Template: "/usr_41/" + secret, Method: secret,
		Verdict: "bogus_verdict", Identities: []string{secret, "alice,bob", "alice", "alice", ""},
		Hits: -3, Statuses: []int{200, 200, 99999, -1},
		Shapes: []string{secret, "sendBeacon:same-origin"}}
	d := e.Detail()
	for _, leak := range []string{secret, "alice,bob", "usr_41", "-3", "99999"} {
		if strings.Contains(d, leak) {
			t.Errorf("hand-built Detail leaks %q: %s", leak, d)
		}
	}
	if !strings.Contains(d, "unjudged") || !strings.Contains(d, "0 hit(s)") {
		t.Errorf("unknown verdict not neutral: %s", d)
	}
	if strings.Count(d, "alice") != 1 {
		t.Errorf("duplicate identities not deduped: %s", d)
	}
	// Positive control: genuine entry still renders its claim.
	good := Analyze([]models.Exchange{reviewEx("alice", "GET", "https://app.example.test/x")})
	if len(good) != 1 || !strings.Contains(good[0].Detail(), "same-origin target") {
		t.Fatalf("positive control: %+v", good)
	}
}

// Punycode spelling of the page host is the same origin,
// not a cross-origin tracker.
func TestReview20261226PunycodeTargetSameOrigin(t *testing.T) {
	got := Analyze([]models.Exchange{page(
		"https://bücher.example.test/x",
		`<script>navigator.sendBeacon("https://xn--bcher-kva.example.test/collect", payload)</script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictSameOrigin {
		t.Fatalf("punycode target judged cross-origin: %+v", got)
	}
}
