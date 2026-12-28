package keyboardguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Second-pass audit 2026-12-28: parenthesised receivers,
// alias copies, call/bind invocation, script-element
// handlers, and inert shapes (closing-tag handlers,
// bogus comments, regex literals after keywords) plus
// a shadowed window qualifier.

func reviewBHits(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261228BTruePositives(t *testing.T) {
	for _, body := range []string{
		`<script>navigator.keyboard.lock()</script>`,
		`<script>(navigator).keyboard.lock()</script>`,
		`<script>(navigator.keyboard).lock()</script>`,
		`<script>const kb=navigator.keyboard; const kb2=kb; kb2.lock()</script>`,
		`<script>const kb=(navigator.keyboard); kb.lock()</script>`,
		`<script>navigator.keyboard.lock.call(navigator.keyboard)</script>`,
		`<script>navigator.keyboard.lock.call(navigator.keyboard,()=>{})</script>`,
		`<script>navigator.keyboard.lock.bind(navigator.keyboard)()</script>`,
		`<script onload="navigator.keyboard.lock()"></script>`,
		`<script>const window=fake; navigator.keyboard.lock()</script>`,
		`<script>const navigator=globalThis.navigator; navigator.keyboard.lock()</script>`,
		`<script>const y=a/b; navigator.keyboard.lock()</script>`,
	} {
		if got := reviewBHits(body); got[VerdictLock] != 1 {
			t.Errorf("missed %q: %v", body, got)
		}
	}
}

func TestReview20261228BFalsePositives(t *testing.T) {
	for _, body := range []string{
		`</div onclick="navigator.keyboard.lock()">`,
		`<?php <script>navigator.keyboard.lock()</script> ?>`,
		`<script>function f(){return /navigator.keyboard.lock(/.test(s)}</script>`,
		`<script>throw /navigator.keyboard.lock(/</script>`,
		`<script>const window=fake; window.navigator.keyboard.lock()</script>`,
		`<script>let kb=navigator.keyboard; kb=fake; const kb2=kb; kb2.lock()</script>`,
		`<script>const f=navigator.keyboard.lock.bind(navigator.keyboard)</script>`,
		`<script>foo(navigator).keyboard.lock()</script>`,
	} {
		if got := reviewBHits(body); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
	}
}
