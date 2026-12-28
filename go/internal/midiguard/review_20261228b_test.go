package midiguard

import "testing"

// 2026-12-28 wave AT second pass: a locally declared
// navigator shadows the global, fn-alias and instance
// uses count only after their definition and before any
// reassignment, a script element's own handler is live,
// standard handler attributes the list missed execute,
// unicode case-folding must not shift tag offsets, and a
// close tag quoted in a template comment does not end
// the template.

const reviewBHTTPS = "https://app.example.test/x"

func reviewBVerdicts(body string) map[string]int {
	return w23Verdicts(body, reviewBHTTPS)
}

func TestReview20261228bNavigatorShadow(t *testing.T) {
	// Positive control.
	if got := reviewBVerdicts(`<script>navigator.requestMIDIAccess({sysex:true})</script>`); got[VerdictSysex] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	// A local navigator is a mock/object, not the API:
	// no request, and no loud sysex.
	for _, body := range []string{
		`<script>const navigator = {requestMIDIAccess(){}}; navigator.requestMIDIAccess({sysex:true})</script>`,
		`<script>function f(navigator){ return navigator.requestMIDIAccess({sysex:true}) }</script>`,
		`<script>const req = navigator.requestMIDIAccess; const navigator = fake; req()</script>`,
		`<script>let navigator; 'requestMIDIAccess' in navigator</script>`,
	} {
		if got := reviewBVerdicts(body); len(got) != 0 {
			t.Errorf("shadowed navigator flagged %q: %v", body, got)
		}
	}
	// Controls: the qualified global counts past a shadow,
	// and a declaration initialised from the real global
	// is the real API.
	for _, body := range []string{
		`<script>const navigator = fake; window.navigator.requestMIDIAccess()</script>`,
		`<script>const navigator = window.navigator; navigator.requestMIDIAccess()</script>`,
		`<script>const {navigator} = window; navigator.requestMIDIAccess()</script>`,
	} {
		if got := reviewBVerdicts(body); got[VerdictRequestAccess] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestReview20261228bAliasOrderAndReassignment(t *testing.T) {
	// Fn alias: use before definition (TDZ) or after
	// reassignment to something else is not the API.
	for _, body := range []string{
		`<script>req(); const req = navigator.requestMIDIAccess</script>`,
		`<script>let req = navigator.requestMIDIAccess; req = fake; req()</script>`,
		`<script>let {requestMIDIAccess: req} = navigator; req = fake; req({sysex:true})</script>`,
	} {
		if got := reviewBVerdicts(body); len(got) != 0 {
			t.Errorf("stale fn alias flagged %q: %v", body, got)
		}
	}
	// Instance: handler before the binding or after the
	// variable is reassigned is not a MIDIAccess handler.
	// (The request itself still inventories.)
	got := reviewBVerdicts(`<script>m.onstatechange = f; const m = await navigator.requestMIDIAccess()</script>`)
	if got[VerdictRequestAccess] != 1 || got[VerdictStateChange] != 0 {
		t.Errorf("handler before instance: %v", got)
	}
	got = reviewBVerdicts(`<script>let m = await navigator.requestMIDIAccess(); m = other; m.onstatechange = f</script>`)
	if got[VerdictRequestAccess] != 1 || got[VerdictStateChange] != 0 {
		t.Errorf("handler after instance reassignment: %v", got)
	}
	// Controls: ordinary alias and instance shapes count.
	got = reviewBVerdicts(`<script>const req = navigator.requestMIDIAccess; req({sysex:true})</script>`)
	if got[VerdictRequestAccess] != 1 || got[VerdictSysex] != 1 {
		t.Errorf("live fn alias: %v", got)
	}
	got = reviewBVerdicts(`<script>const m = await navigator.requestMIDIAccess(); m.onstatechange = f</script>`)
	if got[VerdictStateChange] != 1 {
		t.Errorf("live instance handler: %v", got)
	}
}

func TestReview20261228bHandlerSurface(t *testing.T) {
	// A script element's own event handler is live even
	// with src present.
	if got := reviewBVerdicts(`<script src="x.js" onclick="navigator.requestMIDIAccess()"></script>`); got[VerdictRequestAccess] != 1 {
		t.Errorf("script-element handler missed: %v", got)
	}
	// Standard handler content attributes the list missed.
	for _, body := range []string{
		`<body onfullscreenchange="navigator.requestMIDIAccess()">`,
		`<body onorientationchange="navigator.requestMIDIAccess()">`,
		`<body onpointerlockchange="navigator.requestMIDIAccess()">`,
		`<body onresume="navigator.requestMIDIAccess()">`,
	} {
		if got := reviewBVerdicts(body); got[VerdictRequestAccess] != 1 {
			t.Errorf("handler shape %q missed: %v", body, got)
		}
	}
	if got := reviewBVerdicts(`<div onbanana="navigator.requestMIDIAccess()"></div>`); len(got) != 0 {
		t.Errorf("lookalike handler flagged: %v", got)
	}
}

func TestReview20261228bUnicodeOffsetsAndTemplateComment(t *testing.T) {
	for _, body := range []string{
		"<p>İ</p><script>navigator.requestMIDIAccess()</script>",
		"<p>K</p><script>navigator.requestMIDIAccess()</script>",
	} {
		if got := reviewBVerdicts(body); got[VerdictRequestAccess] != 1 {
			t.Errorf("unicode-offset shape %q missed: %v", body, got)
		}
	}
	// A </template> quoted inside a comment inside the
	// template does not end it: the script after the
	// comment is still template content.
	body := `<template><!-- </template> --><script>navigator.requestMIDIAccess({sysex:true})</script></template>`
	if got := reviewBVerdicts(body); len(got) != 0 {
		t.Errorf("template-comment shape flagged: %v", got)
	}
	// Live control after a real template.
	body = `<template><p>x</p></template><script>navigator.requestMIDIAccess()</script>`
	if got := reviewBVerdicts(body); got[VerdictRequestAccess] != 1 {
		t.Errorf("live after template: %v", got)
	}
}
