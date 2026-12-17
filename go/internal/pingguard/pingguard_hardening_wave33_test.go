package pingguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 33 FP-killer hardening: ping markup quoted in
// script/style/textarea/template/noscript or another
// tag's attribute value is not a served link; percent /
// fullwidth / inet_aton / IPv6 host spellings classify
// by canonical origin; loopback http targets are not a
// cleartext downgrade; identity/method padding folds.

func w33Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{page(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w33HTTPS = "https://app.example.test/home"

func TestWave33InertMarkup(t *testing.T) {
	inert := []string{
		`<script>var s = "<a ping='https://evil.example.test/p'>x</a>";</script>`,
		`<style>/* <a ping="https://evil.example.test/p"> */</style>`,
		`<textarea><a ping="https://evil.example.test/p">x</a></textarea>`,
		`<title><a ping="https://evil.example.test/p">x</a></title>`,
		`<template><a ping="https://evil.example.test/p">x</a></template>`,
		`<template><template></template><a ping="https://evil.example.test/p">x</a></template>`,
		`<noscript><a ping="https://evil.example.test/p">x</a></noscript>`,
		`<div title="<a ping='https://evil.example.test/p'>">x</div>`,
		`<!-- <a ping="https://evil.example.test/p">x</a> -->`,
		`<plaintext><a ping="https://evil.example.test/p">x</a>`,
	}
	for _, body := range inert {
		if got := w33Verdicts(body, w33HTTPS); len(got) != 0 {
			t.Errorf("inert markup flagged %q: %v", body, got)
		}
	}
	got := w33Verdicts(`<template><a ping="https://evil.example.test/p">x</a></template><a ping="/track">y</a>`, w33HTTPS)
	if got[VerdictSameOriginPing] != 1 || len(got) != 1 {
		t.Errorf("live link after template: %v", got)
	}
}

func TestWave33CanonicalHosts(t *testing.T) {
	same := []struct{ pageURL, body string }{
		{w33HTTPS, `<a ping="https://%61pp.example.test/track">x</a>`},
		{w33HTTPS, `<a ping="https://ａpp.example.test/track">x</a>`},
		{w33HTTPS, `<a ping="https://app。example。test/track">x</a>`},
		{"https://127.0.0.1/home", `<a ping="https://2130706433/track">x</a>`},
		{"https://127.0.0.1/home", `<a ping="https://127.1/track">x</a>`},
		{"https://[::1]/home", `<a ping="https://[0:0:0:0:0:0:0:1]/track">x</a>`},
	}
	for _, c := range same {
		got := w33Verdicts(c.body, c.pageURL)
		if got[VerdictSameOriginPing] != 1 || len(got) != 1 {
			t.Errorf("same-origin spelling %s %q: %v", c.pageURL, c.body, got)
		}
	}
	// Same origin spelled two ways is one origin, not multi.
	got := w33Verdicts(`<a ping="https://127.0.0.1/a https://2130706433/b">x</a>`, "https://127.0.0.1/home")
	if got[VerdictMultiTargetPing] != 0 || got[VerdictSameOriginPing] != 2 {
		t.Errorf("aton multi-target FP: %v", got)
	}
	// Percent-encoded page host parses like a browser.
	got = w33Verdicts(`<a ping="/track">x</a>`, "https://%61pp.example.test/home")
	if got[VerdictSameOriginPing] != 1 {
		t.Errorf("percent page host: %v", got)
	}
}

func TestWave33LoopbackDowngrade(t *testing.T) {
	for _, body := range []string{
		`<a ping="http://127.0.0.1/track">x</a>`,
		`<a ping="http://2130706433/track">x</a>`,
		`<a ping="http://localhost/track">x</a>`,
		`<a ping="http://ｌocalhost/track">x</a>`,
	} {
		got := w33Verdicts(body, w33HTTPS)
		if got[VerdictPingDowngrade] != 0 || got[VerdictCrossOriginPing] != 1 {
			t.Errorf("loopback downgrade FP %q: %v", body, got)
		}
	}
	if got := w33Verdicts(`<a ping="http://analytics.example.test/track">x</a>`, w33HTTPS); got[VerdictPingDowngrade] != 1 {
		t.Errorf("real downgrade missed: %v", got)
	}
}

func TestWave33AggregationDeterminismSecrets(t *testing.T) {
	secret := "SECRETTOKEN1234567890"
	mk := func() []models.Exchange {
		return []models.Exchange{
			{IdentityLabel: " alice ", Method: " get ", Status: 200,
				URL:          "https://app.example.test/home?token=" + secret,
				ResponseBody: `<a ping="https://analytics.example.test/p?k=` + secret + `">x</a>`},
			{IdentityLabel: "alice", Method: "GET", Status: 201,
				URL:          "https://app.example.test/home",
				ResponseBody: `<a ping="https://analytics.example.test/p">x</a>`},
		}
	}
	got := Analyze(mk())
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 ||
		got[0].Identities[0] != "alice" || got[0].Method != "GET" {
		t.Fatalf("aggregation: %+v", got)
	}
	if strings.Contains(got[0].Detail(), secret) || strings.Contains(got[0].Detail(), "\n") ||
		strings.Contains(got[0].Detail(), "analytics.example") {
		t.Fatalf("detail leaks/injects: %s", got[0].Detail())
	}
	if again := Analyze(mk()); !reflect.DeepEqual(got, again) {
		t.Fatalf("non-deterministic: %+v vs %+v", got, again)
	}
}

func TestWave33EmptyAndMalformed(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil: %+v", got)
	}
	for _, body := range []string{"", "<a ping=", "<a ping>", "<a ping='  '>", "\xff\xfe<a ping='/t'>"} {
		_ = w33Verdicts(body, w33HTTPS)
	}
	if got := w33Verdicts(`<a ping="/t">x</a>`, "://bad"); len(got) != 0 {
		t.Errorf("bad url flagged: %v", got)
	}
}
