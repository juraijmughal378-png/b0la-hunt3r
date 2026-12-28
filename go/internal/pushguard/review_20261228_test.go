package pushguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-O review (2026-12-28): bracket member access with a
// concatenated literal name, an iframe srcdoc document and
// a javascript: URL are the same call; a concatenated name
// that does not spell a listed method stays inert, and a
// stray '>' in attribute text must not hang the scanner.
func TestReview20261228BracketConcatSrcdocJSURL(t *testing.T) {
	has := func(body string) bool {
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			if e.Verdict == VerdictSubscribe {
				return true
			}
		}
		return false
	}
	if !has(`<script>reg.pushManager.subscribe({})</script>`) {
		t.Fatal("positive control lost")
	}
	if !has("<script>reg.pushManager['sub'+'scribe']({})</script>") {
		t.Error("bracket-concat subscribe missed")
	}
	if !has("<script>reg['push'+'Manager'].subscribe({})</script>") {
		t.Error("bracket-concat pushManager missed")
	}
	if has("<script>reg.pushManager['sub'+'scribex']({})</script>") {
		t.Error("non-method concat name flagged")
	}
	if !has(`<iframe srcdoc="<script>reg.pushManager.subscribe({})</script>"></iframe>`) {
		t.Error("srcdoc script missed")
	}
	if !has(`<a href="javascript:reg.pushManager.subscribe({})">x</a>`) {
		t.Error("javascript: href missed")
	}
	if has(`<iframe sandbox srcdoc="<script>reg.pushManager.subscribe({})</script>"></iframe>`) {
		t.Error("sandboxed srcdoc (no allow-scripts) flagged")
	}
	if !has(`<div a='x'['>']></div><script>reg.pushManager.subscribe({})</script>`) {
		t.Error("stray > in attribute text lost the real script")
	}
}
