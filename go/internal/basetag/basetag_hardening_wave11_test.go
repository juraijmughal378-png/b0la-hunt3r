package basetag

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 11 (extra): single-pass markup scanning,
// invalid ports, NBSP references, secret-shaped labels.

// A base inside noscript (scripting on) or svg/math
// foreign content is not a document base; one at an
// integration point or after a breakout element is HTML
// again and counts, as does the real base after inert
// copies.
func TestWave11InertBaseContextsQuiet(t *testing.T) {
	for _, body := range []string{
		`<noscript><base href="https://evil.example.test/"></noscript>`,
		`<svg><base href="https://evil.example.test/"></svg>`,
		`<math><base href="https://evil.example.test/"></math>`,
		`<svg><desc><svg><base href="https://evil.example.test/"></svg></desc></svg>`,
		`<? <base href="https://evil.example.test/"> ?>`,
		`<![CDATA[ <base href="https://evil.example.test/"> ]]>`,
		`<script><!--<script></script><base href="https://evil.example.test/">--></script>`,
	} {
		if entries := hardAnalyze(body); len(entries) != 0 {
			t.Fatalf("%s entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`<noscript><base href="https://evil.example.test/"></noscript><base href="https://evil.example.test/">`,
		`<svg><foreignObject><base href="https://evil.example.test/"></foreignObject></svg>`,
		`<svg><p><base href="https://evil.example.test/">`,
		`<svg><![CDATA[<base href="https://evil.example.test/">]]></svg><base href="https://evil.example.test/">`,
	} {
		entries := hardAnalyze(body)
		if _, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok {
			t.Fatalf("%s entries = %+v, want cross-origin loud", body, entries)
		}
	}
}

// Abrupt and incorrectly-closed comments end where a
// browser ends them, comment markers inside script text
// delete nothing, and an attribute directly after a
// quoted value is still recognised.
func TestWave11CommentAndAttrSpellings(t *testing.T) {
	for _, body := range []string{
		`<!--><base href="https://evil.example.test/">`,
		`<!---><base href="https://evil.example.test/">`,
		`<!-- x --!><base href="https://evil.example.test/">`,
		`<script>var s="<!--";</script><base href="https://evil.example.test/"><!-- -->`,
		`<!-- <script> --><base href="https://evil.example.test/"><!-- </script> -->`,
		`<base title="x"href="https://evil.example.test/">`,
	} {
		entries := hardAnalyze(body)
		if _, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok {
			t.Fatalf("%s entries = %+v, want cross-origin loud", body, entries)
		}
	}
}

// A port above 65535 rejects the whole URL in a browser:
// such a base never re-roots the page, and a page recorded
// on one is not judged. A leading NBSP is not URL
// whitespace, so the reference stays relative and quiet.
func TestWave11InvalidPortAndNBSP(t *testing.T) {
	for _, body := range []string{
		`<base href="https://app.example.test:99999/">`,
		`<base href="https://evil.example.test:65536/">`,
		`<base href="https://evil.example.test:99999/"><base href="https://evil.example.test/">`,
	} {
		if entries := hardAnalyze(body); len(entries) != 0 {
			t.Fatalf("%s entries = %+v, want none (first href wins, unusable)", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(
		"https://app.example.test:99999/page",
		`<base href="https://evil.example.test/">`)})
	if len(entries) != 0 {
		t.Fatalf("invalid-port page entries = %+v, want none", entries)
	}
	entries = hardAnalyze("<base href=\"\u00a0https://evil.example.test/\">")
	if len(entries) != 1 || entries[0].Loud ||
		entries[0].Verdict != VerdictSameOriginBase {
		t.Fatalf("NBSP base entries = %+v, want one quiet same-origin", entries)
	}
	// Boundary: 65535 is a real (different) origin.
	entries = hardAnalyze(`<base href="https://app.example.test:65535/">`)
	if _, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok {
		t.Fatalf("port 65535 entries = %+v, want cross-origin loud", entries)
	}
}

// Secret-shaped identity/method labels redact in the
// entry and in a hand-built Detail; ordinary labels and
// templates render unchanged, and huge labels cap.
func TestWave11SecretLabelsRedacted(t *testing.T) {
	secret := "ghp_" + strings.Repeat("a1", 12)
	entries := Analyze([]models.Exchange{{
		IdentityLabel: secret, Method: "token=" + secret, Status: 200,
		URL:          "https://app.example.test/page",
		ResponseBody: `<base href="https://evil.example.test/">`,
	}})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), secret) ||
		strings.Contains(strings.Join(entries[0].Identities, " "), secret) ||
		strings.Contains(entries[0].Method, secret) {
		t.Fatalf("secret leaked: %+v / %q", entries[0], entries[0].Detail())
	}
	hand := Entry{Template: "/x/" + secret, Method: secret,
		Verdict: VerdictCrossOriginBase, Loud: true,
		Identities: []string{secret, "alice@example.test"},
		Hits:       1, Statuses: []int{200}, Shapes: []string{"base:cross-origin"}}
	if strings.Contains(hand.Detail(), secret) ||
		strings.Contains(hand.Detail(), "alice@example.test") {
		t.Fatalf("hand-built detail leaks: %q", hand.Detail())
	}
	huge := Analyze([]models.Exchange{{
		IdentityLabel: strings.Repeat("a", 5000), Method: "GET", Status: 200,
		URL:          "https://app.example.test/page",
		ResponseBody: `<base href="/app/">`,
	}})
	if len(huge) != 1 || len(huge[0].Identities) != 1 ||
		len(huge[0].Identities[0]) > 128 {
		t.Fatalf("huge identity not capped: %+v", huge)
	}
}
