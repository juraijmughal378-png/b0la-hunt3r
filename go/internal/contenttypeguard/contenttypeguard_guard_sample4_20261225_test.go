package contenttypeguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-25 guard sample 4: cross-origin aggregation,
// disguised (math/circled/homoglyph) labels, secret
// leakage, signal-only wording.
func TestGuardSample4_20261225(t *testing.T) {
	ex := func(id, method, url string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200,
			URL: url, ResponseBody: `<html><body>x</body></html>`,
			ResponseHeaders: []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: "text/plain; charset=utf-8"}}}
	}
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
	hand := Entry{Verdict: VerdictHTMLBodyNonHTMLType, Loud: true, Hits: -1,
		Method: secret, Template: "/x/" + secret,
		Identities: []string{secret, "alice@example.test"},
		Shapes:     []string{secret}}
	if d := hand.Detail(); strings.Contains(d, "FAKEFAKE") ||
		strings.Contains(d, "alice@example.test") || strings.Contains(d, "-1 hit") {
		t.Errorf("hand-built Detail leaked: %q", d)
	}
	for _, v := range []string{VerdictHTMLBodyNonHTMLType,
		VerdictNonHTMLBodyHTMLType, VerdictMissingContentType,
		VerdictMissingCharset, VerdictDeclaredMismatch,
		VerdictTypeMatchesBody} {
		if d := (Entry{Verdict: v}).Detail(); !strings.Contains(d, "signal only") {
			t.Errorf("verdict %s Detail lacks signal-only: %q", v, d)
		}
	}
}
