package formtransport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(label, rawURL string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: "GET", Status: 200,
		URL: rawURL, ResponseBody: `<form method="post" action="/login"><input name="q"></form>`}
}

func TestReviewLabelsTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "https://app.example.test/usr_41/42.json"),
		reviewEx("whsec_abc123secret", "https://app.example.test/doc-9"),
		reviewEx("alice,bob", "https://app.example.test/alice@localhost"),
		reviewEx("npm_abc123secret", "https://app.example.test/login"),
	})
	for _, e := range entries {
		blob := e.Template + strings.Join(e.Identities, ",") + e.Detail()
		for _, leak := range []string{"whsec_", "npm_", "alice,bob",
			"usr_41", "42.json", "doc-9", "alice@localhost"} {
			if strings.Contains(blob, leak) {
				t.Errorf("leak %q in %+v detail %s", leak, e, e.Detail())
			}
		}
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/usr_41/whsec_abc123secret", Method: "GET",
		Verdict: "bogus", Hits: -3, Statuses: []int{200, 200, 99999},
		Identities: []string{"alice", "alice"},
		Shapes:     []string{"post:https:same-origin:plain"}}
	d := e.Detail()
	for _, leak := range []string{"whsec_", "usr_41", "-3", "99999", "good shape"} {
		if strings.Contains(d, leak) {
			t.Errorf("detail leak/claim %q: %s", leak, d)
		}
	}
	if strings.Count(d, "[200") != 1 && strings.Contains(d, "200 200") {
		t.Errorf("duplicate statuses in detail: %s", d)
	}
}

func TestReviewPunycodeSameOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://münchen.example.test/login",
			ResponseBody: `<form method="post" action="https://xn--mnchen-3ya.example.test/login"><input type="password" name="p"></form>`},
		page("https://app.example.test/login",
			`<form method="post" action="https://other.example.test/login"><input type="password" name="p"></form>`),
	})
	by := verdicts(entries)
	if e := by[VerdictCrossOriginSensitive]; e.Hits != 1 {
		t.Errorf("punycode spelling fabricated cross-origin: %+v", entries)
	}
}
