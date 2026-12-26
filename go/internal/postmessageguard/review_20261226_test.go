package postmessageguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const reviewBody = `<script>window.addEventListener('message', function(e){ act(e.data); });</script>`

func reviewEx(identity, method, url string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: 200, URL: url, ResponseBody: reviewBody}
}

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
	// A secret-shaped explicit-target host label never prints.
	secret := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:          "https://app.example.test/x",
		ResponseBody: `<script>win.postMessage(state, 'https://whsec_1234567890abcdef.example.test');</script>`,
	}})
	for _, e := range secret {
		if strings.Contains(strings.Join(e.Shapes, ",")+e.Detail(), "whsec_") {
			t.Fatalf("explicit host leaked: %+v", e)
		}
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{
		Template: "/usr_41/whsec_1234567890abcdef", Method: "whsec_1234567890abcdef",
		Verdict: "bogus_verdict", Hits: -3,
		Identities: []string{"alice", "alice", "alice,bob"},
		Statuses:   []int{200, 200, 99999, -1},
		Shapes:     []string{"listener", "whsec_1234567890abcdef"},
	}
	d := e.Detail()
	for _, bad := range []string{"whsec_", "usr_41", "-3", "99999", "alice,bob",
		"explicit origin", "no origin check", "targetOrigin '*'"} {
		if strings.Contains(d, bad) {
			t.Fatalf("detail contains %q: %s", bad, d)
		}
	}
	if strings.Count(d, "200") != 1 {
		t.Fatalf("statuses not deduped/filtered: %s", d)
	}
}

func TestReviewPositiveControls(t *testing.T) {
	loud := Analyze([]models.Exchange{reviewEx("alice", "GET", "https://app.example.test/dash")})
	if len(loud) != 1 || loud[0].Verdict != VerdictListenerNoOriginCheck || !loud[0].Loud ||
		loud[0].Identities[0] != "alice" ||
		!strings.Contains(loud[0].Detail(), "no origin check") {
		t.Fatalf("loud control: %+v", loud)
	}
	quiet := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:          "https://app.example.test/dash",
		ResponseBody: `<script>win.postMessage(state, 'https://ok.example.test');</script>`,
	}})
	if len(quiet) != 1 || quiet[0].Verdict != VerdictExplicitTarget || quiet[0].Loud ||
		!strings.Contains(quiet[0].Detail(), "explicit origin") {
		t.Fatalf("quiet control: %+v", quiet)
	}
}
