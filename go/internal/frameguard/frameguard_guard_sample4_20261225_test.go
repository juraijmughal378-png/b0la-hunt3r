package frameguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-25 guard sample 4: cross-origin aggregation,
// disguised (math/circled/homoglyph) labels, secret
// leakage, signal-only wording.
func TestGuardSample4_20261225(t *testing.T) {
	body := `<iframe src="https://widget.example.net/embed"></iframe>`
	ex := func(id, method, url string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200,
			URL: url, ResponseBody: body}
	}
	// Same path, three origins: hits/identities never pool
	// across origins; a default-port spelling groups with
	// its own origin.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.test/dash"),
		ex("alice", "GET", "https://a.test:443/dash"),
		ex("bob", "GET", "https://b.test/dash"),
		ex("carol", "GET", "http://a.test/dash"),
	})
	if len(entries) != 3 {
		t.Fatalf("cross-origin merge: %+v", entries)
	}
	for _, e := range entries {
		if len(e.Identities) != 1 {
			t.Errorf("identities pooled across origins: %+v", e)
		}
	}
	// Disguised spellings of one identity/method aggregate.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.test/dash"),
		ex("\U0001d41a\U0001d425\U0001d422\U0001d41c\U0001d41e", "\U0001d406\U0001d404\U0001d413", "https://a.test/dash"),
		ex("ⓐⓛⓘⓒⓔ", "ⒼⒺⓉ", "https://a.test/dash"),
		ex("аlice", "ＧＥＴ", "https://a.test/dash"),
		ex("ＡＬＩＣＥ", "get", "https://a.test/dash"),
	})
	if len(entries) != 1 || entries[0].Hits != 5 || entries[0].Method != "GET" ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("disguised label split: %+v", entries)
	}
	// Secret-shaped identities (plain and math-disguised)
	// and a hand-built entry never print the secret.
	secret := "sk-" + "live-" + "FAKEFAKEFAKEFAKE"
	entries = Analyze([]models.Exchange{
		ex(secret, "GET", "https://a.test/dash"),
		ex("\U0001d42c\U0001d424-"+"live-"+"FAKEFAKEFAKEFAKE", "GET", "https://a.test/dash"),
	})
	for _, e := range entries {
		if strings.Contains(e.Detail(), "FAKEFAKE") ||
			strings.Contains(strings.Join(e.Identities, ","), "FAKEFAKE") {
			t.Errorf("secret identity leaked: %+v %q", e, e.Detail())
		}
	}
	hand := Entry{Verdict: VerdictCrossOriginUnsandboxed, Loud: true, Hits: -1,
		Method: secret, Template: "/x/" + secret,
		Identities: []string{secret, "alice@example.test"},
		Hosts:      []string{secret + ".example.test"}}
	if d := hand.Detail(); strings.Contains(d, "FAKEFAKE") ||
		strings.Contains(d, "alice@example.test") || strings.Contains(d, "-1 hit") {
		t.Errorf("hand-built Detail leaked: %q", d)
	}
	// Every verdict renders as a signal, not a finding.
	for _, v := range []string{VerdictCrossOriginUnsandboxed,
		VerdictSandboxEscapeCombo, VerdictHTTPFrame, VerdictOpaqueSrc,
		VerdictSandboxed, VerdictSameOrigin} {
		if d := (Entry{Verdict: v}).Detail(); !strings.Contains(d, "signal only") {
			t.Errorf("verdict %s Detail lacks signal-only: %q", v, d)
		}
	}
	// A Cyrillic-homograph framed host is a different
	// origin (loud), a fullwidth spelling of the page host
	// is the same origin a browser resolves (quiet).
	homograph := ex("alice", "GET", "https://app.example.test/dash")
	homograph.ResponseBody = `<iframe src="https://аpp.example.test/embed"></iframe>`
	if got := Analyze([]models.Exchange{homograph}); len(got) != 1 ||
		got[0].Verdict != VerdictCrossOriginUnsandboxed || !got[0].Loud {
		t.Errorf("homograph host read as same-origin: %+v", got)
	}
	fullwidth := ex("alice", "GET", "https://app.example.test/dash")
	fullwidth.ResponseBody = `<iframe src="https://ａpp.example.test/embed"></iframe>`
	if got := Analyze([]models.Exchange{fullwidth}); len(got) != 1 ||
		got[0].Verdict != VerdictSameOrigin {
		t.Errorf("fullwidth host not same-origin: %+v", got)
	}
}
