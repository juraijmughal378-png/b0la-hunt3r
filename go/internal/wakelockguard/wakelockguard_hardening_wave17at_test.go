package wakelockguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave17 AT: lexer synced with vibrateguard (bracket
// concat, optional bracket, raw-text/template inertness,
// handler allowlist, hashbang, linear nested templates),
// shadowed navigator, wakeLock aliases/destructuring,
// call/apply/bind, sentinel double-count, label/method
// normalisation aligned with vibrateguard.

const wave17atCall = `navigator.wakeLock.request('screen')`

func wave17atHits(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave17atLiveSpellings(t *testing.T) {
	for _, body := range []string{
		`<script>navigator['wake'+'Lock'].request('screen')</script>`,
		`<script>navigator.wakeLock['req'+'uest']('screen')</script>`,
		`<script>window['n'+'avigator']['w'+'akeLock'].request('screen')</script>`,
		`<script>navigator?.['wakeLock']?.request('screen')</script>`,
		`<script>navigator.wakeLock.request.call(navigator.wakeLock, 'screen')</script>`,
		`<script>navigator.wakeLock.request.bind(navigator.wakeLock)('screen')</script>`,
		`<script>const wl = navigator.wakeLock; wl.request('screen')</script>`,
		`<script>const r = navigator.wakeLock.request; r('screen')</script>`,
		`<script>const r = navigator.wakeLock.request; r.call(navigator.wakeLock, 'screen')</script>`,
		`<script>const {wakeLock} = navigator; wakeLock.request('screen')</script>`,
		`<script>const {userAgent, wakeLock: wl} = navigator; wl.request('screen')</script>`,
		`<script onload="` + wave17atCall + `"></script>`,
		"#!/usr/bin/env node\n" + wave17atCall,
		`<template><p>x</p></template><script>` + wave17atCall + `</script>`,
		// Qualified spelling counts despite a local shadow.
		`<script>const navigator = fake; window.navigator.wakeLock.request('screen')</script>`,
		`<script>const {navigator} = window; navigator.wakeLock.request('screen')</script>`,
	} {
		if got := wave17atHits(body); got[VerdictRequest] != 1 || len(got) != 1 {
			t.Errorf("live spelling %q: %v", body, got)
		}
	}
}

func TestWave17atInertContextsAndShadow(t *testing.T) {
	for _, body := range []string{
		`<template><script>` + wave17atCall + `</script></template>`,
		`<textarea><script>` + wave17atCall + `</script></textarea>`,
		`<title><script>` + wave17atCall + `</script></title>`,
		`<style><script>` + wave17atCall + `</script></style>`,
		`<noscript><script>` + wave17atCall + `</script></noscript>`,
		`<xmp><script>` + wave17atCall + `</script></xmp>`,
		`<plaintext><script>` + wave17atCall,
		`<div once="` + wave17atCall + `"></div>`,
		`<div onbanana="` + wave17atCall + `"></div>`,
		`<script>const navigator = {wakeLock: {request() {}}}; ` + wave17atCall + `</script>`,
		`<script>function f(navigator) { ` + wave17atCall + ` }</script>`,
		`<script>try {} catch (navigator) { ` + wave17atCall + ` }</script>`,
		`<script>const f = ({navigator}) => ` + wave17atCall + `;</script>`,
		`<script>const {navigator} = foo; ` + wave17atCall + `</script>`,
		`<script>const navigator = fake; 'wakeLock' in navigator</script>`,
		// Dead aliases stay quiet.
		`<script>let wl = navigator.wakeLock; wl++; wl.request('screen')</script>`,
		`<script>let wl = navigator.wakeLock; [wl] = [fake]; wl.request('screen')</script>`,
		`<script>let wl = navigator.wakeLock; for (wl of [fake]) {} wl.request('screen')</script>`,
		`<script>wl.request('screen'); const wl = navigator.wakeLock;</script>`,
		`<script>const wl = foo.wakeLock; wl.request('screen')</script>`,
	} {
		if got := wave17atHits(body); len(got) != 0 {
			t.Errorf("inert/shadow/dead-alias flagged %q: %v", body, got)
		}
	}
}

func TestWave17atSentinelExactHits(t *testing.T) {
	for _, code := range []string{
		`typeof(window.WakeLockSentinel)`,
		`typeof ( ( window.WakeLockSentinel ) )`,
		`x instanceof window.WakeLockSentinel`,
		`window.WakeLockSentinel`,
		`window['Wake'+'LockSentinel']`,
	} {
		if got := wave17atHits(`<script>` + code + `</script>`); got[VerdictSentinel] != 1 || len(got) != 1 {
			t.Errorf("sentinel %q: %v", code, got)
		}
	}
}

func TestWave17atAggregationNormalisation(t *testing.T) {
	body := `<script>` + wave17atCall + `</script>`
	mk := func(id, method string) models.Exchange {
		e := ex("https://app.example.test/x", body)
		e.IdentityLabel, e.Method = id, method
		return e
	}
	out := Analyze([]models.Exchange{
		mk("alice\u2028FAKE", "G\u00a0ET"),
		mk("alice", "GET\u202e"),
	})
	if len(out) != 1 || out[0].Method != "GET" || out[0].Hits != 2 ||
		!reflect.DeepEqual(out[0].Identities, []string{"alice"}) ||
		strings.Contains(out[0].Detail(), "FAKE") ||
		strings.Contains(out[0].Detail(), "\u2028") {
		t.Fatalf("unicode padding must aggregate: %+v", out)
	}
}

func TestWave17atNestedTemplatesLinear(t *testing.T) {
	// Regression: the pre-sync lexer re-lexed each template
	// interpolation, so this body took over a minute.
	body := "<script>" + strings.Repeat("`a${", 2000) + wave17atCall +
		strings.Repeat("}`", 2000) + "</script>"
	if got := wave17atHits(body); got[VerdictRequest] != 1 {
		t.Fatalf("nested templates: %v", got)
	}
}

func TestWave17atSyncedLexerContexts(t *testing.T) {
	for _, body := range []string{
		`<!-- <script>` + wave17atCall + `</script> -->`,
		`<script>const re = /navigator\.wakeLock\.request\(/;</script>`,
		`<script>return /wakeLock/;</script>`,
		"<script><!-- " + wave17atCall + "\n</script>",
		`<script>const s = "` + wave17atCall + `";</script>`,
	} {
		if got := wave17atHits(body); len(got) != 0 {
			t.Errorf("quoted/commented flagged %q: %v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const x = a / b / c; ` + wave17atCall + `</script>`,
		`<script>const s = ` + "`${" + wave17atCall + "}`" + `;</script>`,
		`<button onclick="` + wave17atCall + `">x</button>`,
		`<script type="module">` + wave17atCall + `</script>`,
	} {
		if got := wave17atHits(body); got[VerdictRequest] != 1 {
			t.Errorf("live after lexer context %q: %v", body, got)
		}
	}
}
