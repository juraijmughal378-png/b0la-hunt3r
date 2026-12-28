package locksguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Second-pass audit 2026-12-28: alias/destructured
// locks objects, parenthesised receivers, call/bind
// invocation and script-element handlers must
// inventory; shadowed navigator/window, closing-tag
// handlers, bogus comments, HTML-like JS comments and
// regex literals after keywords must stay inert.

func reviewBHits(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261228BTruePositives(t *testing.T) {
	for _, body := range []string{
		`<script>navigator.locks.request('x',()=>{})</script>`,
		`<script>(navigator).locks.request('x',()=>{})</script>`,
		`<script>(navigator.locks).request('x',()=>{})</script>`,
		`<script>const lk=navigator.locks; lk.request('x',()=>{})</script>`,
		`<script>const {locks}=navigator; locks.request('x',()=>{})</script>`,
		`<script>const {locks:lk}=window.navigator; lk.request('x',()=>{})</script>`,
		`<script>const lk=navigator.locks; const lk2=lk; lk2.request('x',()=>{})</script>`,
		`<script>navigator.locks.request.call(navigator.locks,'x',()=>{})</script>`,
		`<script>navigator.locks.request.bind(navigator.locks)('x',()=>{})</script>`,
		`<script onload="navigator.locks.request('x',()=>{})"></script>`,
		`<script>const navigator=fake; window.navigator.locks.request('x',()=>{})</script>`,
		`<p>x</textarea><script>navigator.locks.request('x',()=>{})</script>`,
	} {
		if got := reviewBHits(body); got[VerdictRequest] != 1 {
			t.Errorf("missed %q: %v", body, got)
		}
	}
	// HTML-like comment hides its line only.
	got := reviewBHits("<script><!-- navigator.locks.request('x')\nnavigator.locks.query()</script>")
	if got[VerdictQuery] != 1 || got[VerdictRequest] != 0 {
		t.Errorf("html-comment shape: %v", got)
	}
}

func TestReview20261228BFalsePositives(t *testing.T) {
	for _, body := range []string{
		`<script>const navigator=fake; navigator.locks.request('x',()=>{})</script>`,
		`<script>function f(navigator){navigator.locks.request('x',()=>{})}</script>`,
		`<script>const window=fake; window.navigator.locks.request('x',()=>{})</script>`,
		`</div onclick="navigator.locks.request('x',()=>{})">`,
		`<?php <script>navigator.locks.request('x',()=>{})</script> ?>`,
		"<script><!-- navigator.locks.request('x')\n</script>",
		`<script>function f(){return /navigator.locks.request(/.test(s)}</script>`,
		`<script>throw /navigator.locks.request(/</script>`,
		`<script>let lk=navigator.locks; lk=make(); lk.request('x',()=>{})</script>`,
		`<script>lk.request('x',()=>{}); const lk=navigator.locks</script>`,
		`<script>const {locks:lk}=foo.navigator; lk.request('x',()=>{})</script>`,
		`<script>foo(navigator).locks.request('x',()=>{})</script>`,
		`<textarea/><script>navigator.locks.request('x',()=>{})</script></textarea>`,
	} {
		if got := reviewBHits(body); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
	}
}
