package notificationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-O review (2026-12-28): a keyword operator before the
// global name (void/typeof/await/return/...) is not a member
// access; foo.Notification and a stray '>' in attribute text
// must stay inert / not hang the scanner.
func TestReview20261228KeywordPrefix(t *testing.T) {
	has := func(body string) bool {
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			if e.Verdict == VerdictRequestPermission {
				return true
			}
		}
		return false
	}
	if !has(`<script>Notification.requestPermission()</script>`) {
		t.Fatal("positive control lost")
	}
	for _, prefix := range []string{"void ", "typeof ", "await ",
		"yield ", "delete ", "!"} {
		if !has("<script>" + prefix +
			"Notification.requestPermission()</script>") {
			t.Errorf("prefix %q missed", prefix)
		}
	}
	if !has(`<script>function f(){return Notification.requestPermission()}</script>`) {
		t.Error("return prefix missed")
	}
	if has(`<script>foo.Notification.requestPermission()</script>`) {
		t.Error("member lookalike flagged")
	}
	if has(`<script>foo . Notification.requestPermission()</script>`) {
		t.Error("spaced member lookalike flagged")
	}
	if !has(`<div a='x'['>']></div><script>Notification.requestPermission()</script>`) {
		t.Error("stray > in attribute text lost the real script")
	}
}
