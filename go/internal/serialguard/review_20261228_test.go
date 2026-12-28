package serialguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-O review (2026-12-28): destructuring with no space
// after the declaration keyword (const{serial}=navigator)
// is the same alias; a stray '>' in attribute text must not
// hang the scanner.
func TestReview20261228DestructureNoSpace(t *testing.T) {
	has := func(body string) bool {
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			if e.Verdict == VerdictRequestPort {
				return true
			}
		}
		return false
	}
	if !has(`<script>navigator.serial.requestPort()</script>`) {
		t.Fatal("positive control lost")
	}
	if !has(`<script>const {serial} = navigator; serial.requestPort()</script>`) {
		t.Error("spaced destructuring control lost")
	}
	if !has(`<script>const{serial}=navigator;serial.requestPort()</script>`) {
		t.Error("no-space destructuring missed")
	}
	if !has(`<script>let{serial:s}=navigator;s.requestPort()</script>`) {
		t.Error("no-space renamed destructuring missed")
	}
	if has(`<script>const{serial}=other;serial.requestPort()</script>`) {
		t.Error("destructuring from unrelated object flagged")
	}
	if !has(`<div a='x'['>']></div><script>navigator.serial.requestPort()</script>`) {
		t.Error("stray > in attribute text lost the real script")
	}
}
