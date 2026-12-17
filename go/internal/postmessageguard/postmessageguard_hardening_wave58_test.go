package postmessageguard

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 58 (2026-12-17): adversarial FP/TP,
// aggregation-sanitisation and bounded-time shapes. Only
// executable code may flag; prose, raw-text/RCDATA,
// template/noscript content, non-JS script types and the
// inert inline body of a src script must stay quiet,
// while qualified, bracket, optional-chain,
// escape-spelled and concatenated spellings of the real
// API must still inventory. Identity/method padding must
// aggregate without injecting Detail lines, secrets must
// never reach output, and huge adversarial bodies must
// scan in bounded (linear) time.

func wave58Entries(body string) []Entry {
	return Analyze([]models.Exchange{page(body)})
}

func TestWave58NonExecutableShapesQuiet(t *testing.T) {
	quiet := []string{
		// Prose in HTML is not a JS response.
		`<p>addEventListener('message', h); parent.postMessage(s, '*');</p>`,
		`<p>Use window.onmessage = handler to receive messages.</p>`,
		// Non-JS script types and the inert inline body of
		// a src script never run.
		`<script type="text/plain">addEventListener('message', h); parent.postMessage(s, '*');</script>`,
		`<script type="application/json">addEventListener('message', h)</script>`,
		`<script type="importmap">addEventListener('message', h)</script>`,
		`<script src="/x.js">addEventListener('message', h); parent.postMessage(s, '*');</script>`,
		// Raw-text / RCDATA / template / noscript content
		// is inert text, never markup.
		`<textarea><script>addEventListener('message', h)</script></textarea>`,
		`<title><script>addEventListener('message', h)</script></title>`,
		`<style>/* <script>addEventListener('message', h)</script> */</style>`,
		`<template><script>addEventListener('message', h)</script><body onmessage="act()"></body></template>`,
		`<template><template></template><script>addEventListener('message', h)</script></template>`,
		`<noscript><script>addEventListener('message', h)</script></noscript>`,
		`<xmp><script>addEventListener('message', h)</script></xmp>`,
		`<iframe><script>addEventListener('message', h)</script></iframe>`,
		`<plaintext><script>addEventListener('message', h)</script>`,
		// Template-literal text (including after a nested
		// template interpolation) is a string, not code.
		"<script>var s=`a ${`b`} addEventListener('message', h); parent.postMessage(s, '*')`;</script>",
		// An HTML-like comment comments out the line.
		`<script><!-- addEventListener('message', h); parent.postMessage(s, '*'); --></script>`,
		// onmessage is a window handler only on
		// body/frameset; on a div it is inert data, and a
		// made-up handler attribute never runs.
		`<div onmessage="act(event.data)">x</div>`,
		`<button onbanana="parent.postMessage(s, '*')">x</button>`,
		// Unterminated literals are syntax errors; their
		// partial values must not pose as arguments.
		`<script>addEventListener('message</script>`,
		"<script>win.postMessage(s, `*</script>",
		// Regex literal text is inert.
		`<script>var r=/addEventListener\('message'\)/; var q=/postMessage\(s,'\*'/;</script>`,
	}
	for _, body := range quiet {
		if entries := wave58Entries(body); len(entries) != 0 {
			t.Errorf("non-executable body %q entries = %+v, want none", body, entries)
		}
	}
	// Positive controls: real code after inert content,
	// JS script types, and body/frameset onmessage count.
	loud := []string{
		`<textarea>x</textarea><script>addEventListener('message', h)</script>`,
		`<template><script>addEventListener('message', h)</script></template><script>addEventListener('message', h)</script>`,
		`<script type="module">addEventListener('message', h)</script>`,
		`<script type="text/javascript">addEventListener('message', h)</script>`,
		`<body onmessage="act(event.data)"><p>hi</p></body>`,
		`<frameset onmessage="act(event.data)"></frameset>`,
	}
	for _, body := range loud {
		if _, ok := verdicts(wave58Entries(body))[VerdictListenerNoOriginCheck]; !ok {
			t.Errorf("executable body %q missed listener verdict", body)
		}
	}
}

func TestWave58QualifiedBracketEscapeSpellings(t *testing.T) {
	listeners := []string{
		`<script>window['addEventListener']('message', h);</script>`,
		`<script>globalThis.addEventListener?.('message', h);</script>`,
		`<script>window?.addEventListener('message', h);</script>`,
		`<script>addEventListen\u0065r('message', h);</script>`,
		`<script>addEventListener('mess' + 'age', h);</script>`,
		`<script>self['on' + 'message'] = h;</script>`,
		`<script>window.onmess\u0061ge = h;</script>`,
		`<script>onmessage = h;</script>`,
		`<script>globalThis.onmessage = h;</script>`,
		`<body onload="addEventListener('message', h)"><p>hi</p></body>`,
		"<script>var s=`${addEventListener('message', h)}`;</script>",
	}
	for _, body := range listeners {
		if _, ok := verdicts(wave58Entries(body))[VerdictListenerNoOriginCheck]; !ok {
			t.Errorf("listener spelling %q missed", body)
		}
	}
	sends := []string{
		`<button onclick="parent.postMessage(s, '*')">x</button>`,
		`<button onclick="parent.postMessage(s, &#39;*&#39;)">x</button>`,
		"<script>var s=`${parent.postMessage(x, '*')}`;</script>",
	}
	for _, body := range sends {
		if _, ok := verdicts(wave58Entries(body))[VerdictWildcardTarget]; !ok {
			t.Errorf("send spelling %q missed wildcard verdict", body)
		}
	}
	// JSON.parse in bracket / escape spelling still adds
	// the parse verdict beside an unchecked listener.
	for _, body := range []string{
		`<script>addEventListener('message', e => JSON['parse'](e.data));</script>`,
		`<script>addEventListener('message', e => JSON.p\u0061rse(e.data));</script>`,
	} {
		if _, ok := verdicts(wave58Entries(body))[VerdictListenerJSONParse]; !ok {
			t.Errorf("JSON.parse spelling %q missed parse verdict", body)
		}
	}
	// Origin-check spellings quiet a real listener:
	// reversed comparison, bracket/escape origin,
	// startsWith, allowlist .has, switch, and a check
	// inside the onmessage handler attribute itself.
	checked := []string{
		`<script>addEventListener('message', e => { if ('https://ok.example.test' !== e.origin) return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if (e['origin'] !== 'https://ok.example.test') return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if (e.orig\u0069n !== 'https://ok.example.test') return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if (!e.origin.startsWith('https://ok.example.test')) return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if (!allowed.has(e.origin)) return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { switch (e.origin) { case 'https://ok.example.test': act(e.data); } });</script>`,
		`<body onmessage="if (event.origin !== 'https://ok.example.test') return; act(event.data)"><p>hi</p></body>`,
	}
	for _, body := range checked {
		entries := wave58Entries(body)
		if _, ok := verdicts(entries)[VerdictListenerWithOriginCheck]; !ok {
			t.Errorf("origin-checked body %q entries = %+v, want quiet verdict", body, entries)
		}
		for _, e := range entries {
			if e.Loud {
				t.Errorf("origin-checked body %q has loud entry %+v", body, e)
			}
		}
	}
}

func TestWave58ReceiverAndAssignmentLookalikes(t *testing.T) {
	quiet := []string{
		// Worker / port / socket message handlers are not
		// window postMessage listeners.
		`<script>worker.onmessage = h;</script>`,
		`<script>port.onmessage = h;</script>`,
		`<script>channel.port1.onmessage = h;</script>`,
		`<script>socket.addEventListener('message', h);</script>`,
		`<script>worker.addEventListener('message', h);</script>`,
		`<script>document.addEventListener('message', h);</script>`,
		// $-glued identifiers are different names.
		`<script>$addEventListener('message', h); $postMessage(s, '*'); $onmessage = h;</script>`,
		// Arrow parameter and shadow declarations named
		// onmessage assign no handler.
		`<script>const f = onmessage => act(onmessage);</script>`,
		`<script>let onmessage = h;</script>`,
		`<script>const onmessage = h;</script>`,
		// Constructing the API throws; it registers/sends
		// nothing.
		`<script>new addEventListener('message', h);</script>`,
		`<script>new postMessage(s, '*');</script>`,
		`<script>new win.postMessage(s, '*');</script>`,
		// messageerror is a different event.
		`<script>window.onmessageerror = h; addEventListener('messageerror', h);</script>`,
	}
	for _, body := range quiet {
		if entries := wave58Entries(body); len(entries) != 0 {
			t.Errorf("lookalike body %q entries = %+v, want none", body, entries)
		}
	}
	// A location.origin comparison is not an event-origin
	// check and must not quiet a real listener.
	body := `<script>addEventListener('message', e => { if (location.origin !== 'https://ok.example.test') return; act(e.data); });</script>`
	if _, ok := verdicts(wave58Entries(body))[VerdictListenerNoOriginCheck]; !ok {
		t.Errorf("location.origin comparison wrongly quieted listener: %+v", wave58Entries(body))
	}
	// A non-global JSON.parse is not the JSON.parse sink.
	body = `<script>addEventListener('message', e => foo.JSON.parse(e.data));</script>`
	entries := wave58Entries(body)
	if _, ok := verdicts(entries)[VerdictListenerJSONParse]; ok {
		t.Errorf("foo.JSON.parse wrongly flagged: %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictListenerNoOriginCheck]; !ok {
		t.Errorf("listener beside foo.JSON.parse missed: %+v", entries)
	}
}

func TestWave58WildcardLookalikesAndExplicitHosts(t *testing.T) {
	wild := []string{
		`<script>win.postMessage(s, {'targetOrigin': '*'});</script>`,
		`<script>win.postMessage(s, {['targetOrigin']: '*'});</script>`,
		`<script>win.postMessage(s, {targetOrig\u0069n: '*'});</script>`,
		`<script>win.postMessage(s, ('*'));</script>`,
		`<script>win.postMessage(s, '*' + '');</script>`,
		`<script>win['postMessage'](s, '*');</script>`,
		`<script>win['post' + 'Message'](s, '*');</script>`,
		`<script>win.postMess\u0061ge(s, '*');</script>`,
		`<script>win?.postMessage(s, '*');</script>`,
		`<script>win.postMessage?.(s, '*');</script>`,
		// Duplicate option keys: the last one wins.
		`<script>win.postMessage(s, {targetOrigin: 'https://ok.example.test', targetOrigin: '*'});</script>`,
	}
	for _, body := range wild {
		if _, ok := verdicts(wave58Entries(body))[VerdictWildcardTarget]; !ok {
			t.Errorf("wildcard spelling %q missed", body)
		}
	}
	// Wildcard lookalikes never take the loud verdict:
	// only the exact '*' is the wildcard targetOrigin.
	for _, body := range []string{
		`<script>win.postMessage(s, '**');</script>`,
		`<script>win.postMessage(s, ' *');</script>`,
		`<script>win.postMessage(s, '* ');</script>`,
		`<script>win.postMessage(s, '*/');</script>`,
		`<script>win.postMessage(s, 'https://*');</script>`,
		`<script>win.postMessage(s, 'https://*.example.test');</script>`,
		// A nested targetOrigin is not the send option.
		`<script>win.postMessage(s, {x: {targetOrigin: '*'}});</script>`,
	} {
		if _, ok := verdicts(wave58Entries(body))[VerdictWildcardTarget]; ok {
			t.Errorf("wildcard lookalike %q wrongly loud: %+v", body, wave58Entries(body))
		}
	}
	// Last duplicate key wins the other way too, and a
	// nested wildcard beside an explicit top-level
	// targetOrigin stays explicit.
	for _, body := range []string{
		`<script>win.postMessage(s, {targetOrigin: '*', targetOrigin: 'https://parent.example.test'});</script>`,
		`<script>win.postMessage(s, {targetOrigin: 'https://parent.example.test', x: {targetOrigin: '*'}});</script>`,
	} {
		entries := wave58Entries(body)
		if _, ok := verdicts(entries)[VerdictExplicitTarget]; !ok {
			t.Errorf("explicit body %q entries = %+v, want explicit verdict", body, entries)
		}
		if _, ok := verdicts(entries)[VerdictWildcardTarget]; ok {
			t.Errorf("explicit body %q wrongly wildcard: %+v", body, entries)
		}
	}
	// Explicit hosts: loopback spellings canonicalise,
	// trailing dots fold, concatenation resolves, '/'
	// is the same-origin target, and a token-shaped
	// subdomain label is redacted, never recorded.
	shapeCases := []struct{ body, shape string }{
		{`<script>win.postMessage(s, 'http://127.1');</script>`, "explicit-target:127.0.0.1"},
		{`<script>win.postMessage(s, 'http://0x7f000001/');</script>`, "explicit-target:127.0.0.1"},
		{`<script>win.postMessage(s, 'http://2130706433');</script>`, "explicit-target:127.0.0.1"},
		{`<script>win.postMessage(s, 'http://0177.0.0.1');</script>`, "explicit-target:127.0.0.1"},
		{`<script>win.postMessage(s, 'http://[0:0:0:0:0:0:0:1]/');</script>`, "explicit-target:::1"},
		{`<script>win.postMessage(s, 'https://LOCALHOST./');</script>`, "explicit-target:localhost"},
		{`<script>win.postMessage(s, 'https://parent.example.test./');</script>`, "explicit-target:parent.example.test"},
		{`<script>win.postMessage(s, ('https://parent' + '.example.test'));</script>`, "explicit-target:parent.example.test"},
		{`<script>win.postMessage(s, '/');</script>`, "explicit-target:same-origin"},
		{`<script>win.postMessage(s, 'https://aGVsbG9Xb3JsZA1234567890abcd.example.test/');</script>`, "explicit-target:{redacted}"},
	}
	for _, c := range shapeCases {
		entries := wave58Entries(c.body)
		e, ok := verdicts(entries)[VerdictExplicitTarget]
		if !ok || len(e.Shapes) != 1 || e.Shapes[0] != c.shape {
			t.Errorf("body %q entries = %+v, want shape %q", c.body, entries, c.shape)
		}
		if strings.Contains(e.Detail(), "aGVsbG9Xb3JsZA1234567890abcd") {
			t.Errorf("explicit target leaks token label: %s", e.Detail())
		}
	}
}

func TestWave58AggregationSanitizationDeterminism(t *testing.T) {
	body := `<script>addEventListener('message', h);</script>`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " get ", Status: 200,
			URL: "https://app.example.test/items/123", ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 201,
			URL: "https://app.example.test/items/456", ResponseBody: body},
		{IdentityLabel: "bob\nFAKE", Method: "G\tET", Status: 200,
			URL: "https://app.example.test/items/789", ResponseBody: body},
	})
	if len(entries) != 1 {
		t.Fatalf("padded spellings did not aggregate: %+v", entries)
	}
	e := entries[0]
	if e.Hits != 3 || e.Method != "GET" || e.Template != "/items/{id}" {
		t.Errorf("aggregation = %+v", e)
	}
	if len(e.Identities) != 2 || e.Identities[0] != "alice" ||
		strings.Contains(e.Identities[1], "\n") {
		t.Errorf("identities not normalised: %q", e.Identities)
	}
	if strings.Contains(e.Detail(), "\n") {
		t.Errorf("detail carries injected line: %q", e.Detail())
	}
	// Method/identity control characters cannot inject
	// Detail lines; a control in the path cannot either.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "a\rFAKE\u2028MORE", Method: "GET\nFAKE", Status: 200,
			URL: "https://app.example.test/%0Afake/123", ResponseBody: body},
		{IdentityLabel: "alice", Method: "\u00a0get\u00a0", Status: 200,
			URL: "https://app.example.test/items/123", ResponseBody: body},
	})
	for _, en := range entries {
		if strings.ContainsAny(en.Template, "\n\r\u2028\u2029") ||
			strings.ContainsAny(en.Detail(), "\n\r\u2028\u2029") {
			t.Errorf("control character survived: %+v detail %q", en, en.Detail())
		}
		if strings.Contains(en.Method, "\u00a0") {
			t.Errorf("method padding survived: %+v", en)
		}
	}
	// A token-shaped path segment never reaches output.
	token := "aGVsbG9Xb3JsZA1234567890abcdEF"
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/reset/" + token, ResponseBody: body},
	})
	for _, en := range entries {
		if strings.Contains(en.Detail(), token) ||
			strings.Contains(en.Template, token) {
			t.Errorf("path token leaked: %+v", en)
		}
	}
	// Reversed input order yields identical output.
	exchanges := []models.Exchange{
		{IdentityLabel: "bob", Method: "POST", Status: 204,
			URL:          "https://app.example.test/b/1",
			ResponseBody: `<script>parent.postMessage(s, 'https://parent.example.test');</script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/a/2",
			ResponseBody: `<script>addEventListener('message', h); parent.postMessage(s, '*');</script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 201,
			URL:          "https://app.example.test/a/3",
			ResponseBody: `<script>addEventListener('message', e => JSON.parse(e.data));</script>`},
	}
	forward := Analyze(exchanges)
	reversed := Analyze([]models.Exchange{exchanges[2], exchanges[1], exchanges[0]})
	if !reflect.DeepEqual(forward, reversed) {
		t.Errorf("reorder changed output:\nforward  %+v\nreversed %+v", forward, reversed)
	}
}

func TestWave58HugeInputsBounded(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		verdict string // "" means no entries expected
	}{
		{
			// Many HTML comments: stripping must be a
			// single linear pass, not a copy per comment.
			name:    "many comments",
			body:    strings.Repeat("<!--x-->", 30000) + `<script>addEventListener('message', h)</script>`,
			verdict: VerdictListenerNoOriginCheck,
		},
		{
			// Deeply nested postMessage calls: argument
			// scanning must jump matched brackets, not
			// rescan every nested span per call.
			name:    "nested postMessage",
			body:    `<script>` + strings.Repeat("postMessage(", 15000) + `s, '*'` + strings.Repeat(")", 15000) + `</script>`,
			verdict: VerdictWildcardTarget,
		},
		{
			// Deeply nested template literals must lex
			// iteratively in linear time, and real code
			// after them still counts.
			name:    "nested templates",
			body:    "<script>var s=" + strings.Repeat("`${", 20000) + "`x`" + strings.Repeat("}`", 20000) + `; addEventListener('message', h);</script>`,
			verdict: VerdictListenerNoOriginCheck,
		},
		{
			// Unterminated \u{ escapes must not each scan
			// to the end of the body.
			name:    "unterminated unicode escapes",
			body:    `<script>var s='` + strings.Repeat(`\u{`, 40000) + `';</script>`,
			verdict: "",
		},
		{
			name:    "nested templates html",
			body:    strings.Repeat("<template>", 20000) + `<script>addEventListener('message', h)</script>`,
			verdict: "",
		},
		{
			name:    "huge string literal",
			body:    `<script>var s='` + strings.Repeat("x", 200000) + `'; addEventListener('message', h);</script>`,
			verdict: VerdictListenerNoOriginCheck,
		},
	}
	for _, c := range cases {
		start := time.Now()
		entries := wave58Entries(c.body)
		if elapsed := time.Since(start); elapsed > 8*time.Second {
			t.Errorf("%s took %v, want bounded linear scan", c.name, elapsed)
		}
		if c.verdict == "" {
			if len(entries) != 0 {
				t.Errorf("%s entries = %+v, want none", c.name, entries)
			}
		} else if _, ok := verdicts(entries)[c.verdict]; !ok {
			t.Errorf("%s entries = %+v, want %s", c.name, entries, c.verdict)
		}
	}
	// Empty and malformed inputs degrade without panic
	// or invention; a BOM or invalid-UTF-8 prefix does
	// not hide a real shape.
	for _, body := range []string{"", "<", "<script", "<script>", "\x00\x01\x02"} {
		_ = wave58Entries(body)
	}
	for _, body := range []string{
		"\ufeff<script>addEventListener('message', h)</script>",
		"\xff\xfe<script>addEventListener('message', h)</script>",
	} {
		if _, ok := verdicts(wave58Entries(body))[VerdictListenerNoOriginCheck]; !ok {
			t.Errorf("prefixed body %q missed listener", body)
		}
	}
}
