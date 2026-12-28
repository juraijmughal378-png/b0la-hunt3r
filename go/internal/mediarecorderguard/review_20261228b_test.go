package mediarecorderguard

import "testing"

// 2026-12-28 wave AT second pass: regex literals after
// keywords are inert, handler attributes on closing tags
// are inert while a script element's own handler is live,
// newer standard handler attributes execute, a unicode
// case-folding character before the script must not shift
// tag offsets, and an import binding shadows the global.

const reviewBHTTPS = "https://app.example.test/x"

func reviewBVerdicts(body string) map[string]int {
	return w23Verdicts(body, reviewBHTTPS)
}

func TestReview20261228bRegexAfterKeyword(t *testing.T) {
	// Positive control.
	if got := reviewBVerdicts(`<script>new MediaRecorder(s)</script>`); got[VerdictRecorder] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	// A regex literal after a keyword is a literal, not
	// division: the shape quoted inside it is inert.
	for _, body := range []string{
		`<script>function f(){ return /new MediaRecorder(s)/.test(x) }</script>`,
		`<script>const ok = typeof /new MediaRecorder(s)/ === 'object'</script>`,
		`<script>switch (x) { case /new MediaRecorder(s)/.source: break }</script>`,
	} {
		if got := reviewBVerdicts(body); len(got) != 0 {
			t.Errorf("regex-after-keyword flagged %q: %v", body, got)
		}
	}
	// Division after a property named like a keyword, and
	// a real construction after a regex, still count.
	for _, body := range []string{
		`<script>const q = foo.return / 2; new MediaRecorder(s)</script>`,
		`<script>function f(){ const r = /x/; return new MediaRecorder(s) }</script>`,
	} {
		if got := reviewBVerdicts(body); got[VerdictRecorder] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestReview20261228bHandlerSurface(t *testing.T) {
	// Attributes on a closing tag are ignored by the
	// parser: the quoted handler never runs.
	if got := reviewBVerdicts(`<button>x</button onclick="new MediaRecorder(s)">`); len(got) != 0 {
		t.Errorf("closing-tag handler flagged: %v", got)
	}
	// A script element's own event handler is live even
	// though its inline content is not (src present).
	if got := reviewBVerdicts(`<script src="x.js" onclick="new MediaRecorder(s)"></script>`); got[VerdictRecorder] != 1 {
		t.Errorf("script-element handler missed: %v", got)
	}
	// Newer standard handler content attributes execute.
	for _, body := range []string{
		`<body onpagereveal="new MediaRecorder(s)">`,
		`<body onpageswap="new MediaRecorder(s)">`,
		`<div onscrollsnapchange="new MediaRecorder(s)"></div>`,
		`<div onselectionchange="new MediaRecorder(s)"></div>`,
		`<div onselectstart="new MediaRecorder(s)"></div>`,
		`<body onfreeze="new MediaRecorder(s)">`,
		`<body onresume="new MediaRecorder(s)">`,
	} {
		if got := reviewBVerdicts(body); got[VerdictRecorder] != 1 {
			t.Errorf("handler shape %q missed: %v", body, got)
		}
	}
	// Inert lookalike stays silent.
	if got := reviewBVerdicts(`<div onbanana="new MediaRecorder(s)"></div>`); len(got) != 0 {
		t.Errorf("lookalike handler flagged: %v", got)
	}
}

func TestReview20261228bUnicodeOffsets(t *testing.T) {
	// U+0130 lower-cases to two runes; byte offsets into
	// the body must not shift or the script is missed.
	for _, body := range []string{
		"<p>İ</p><script>new MediaRecorder(s)</script>",
		"<p>K</p><script>new MediaRecorder(s)</script>",
	} {
		if got := reviewBVerdicts(body); got[VerdictRecorder] != 1 {
			t.Errorf("unicode-offset shape %q missed: %v", body, got)
		}
	}
}

func TestReview20261228bImportShadow(t *testing.T) {
	// An import binding named MediaRecorder is the local
	// value, not the browser global.
	for _, body := range []string{
		`<script type="module">import {MediaRecorder} from './fake.js'; new MediaRecorder(s)</script>`,
		`<script type="module">import MediaRecorder from './fake.js'; new MediaRecorder(s)</script>`,
		`<script type="module">import {Fake as MediaRecorder} from './fake.js'; new MediaRecorder(s)</script>`,
		`<script type="module">import * as MediaRecorder from './fake.js'; new MediaRecorder(s)</script>`,
	} {
		if got := reviewBVerdicts(body); len(got) != 0 {
			t.Errorf("import-shadowed shape flagged %q: %v", body, got)
		}
	}
	// Controls: importing under another name leaves the
	// global live, and the qualified global still counts
	// past an import shadow.
	for _, body := range []string{
		`<script type="module">import {MediaRecorder as MR} from './fake.js'; new MediaRecorder(s)</script>`,
		`<script type="module">import {MediaRecorder} from './fake.js'; new window.MediaRecorder(s)</script>`,
	} {
		if got := reviewBVerdicts(body); got[VerdictRecorder] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}
