package opfsguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-O review (2026-12-28): the storage object reached
// through an alias or destructuring is the same OPFS shape;
// a use before the alias, after reassignment, or on an
// unrelated object stays inert. A stray '>' in attribute
// text must not hang the scanner.
func TestReview20261228StorageAlias(t *testing.T) {
	has := func(body string) bool {
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			if e.Verdict == VerdictGetDirectory {
				return true
			}
		}
		return false
	}
	if !has(`<script>navigator.storage.getDirectory()</script>`) {
		t.Fatal("positive control lost")
	}
	if !has(`<script>const s=navigator.storage;s.getDirectory()</script>`) {
		t.Error("storage alias missed")
	}
	if !has(`<script>const{storage}=navigator;storage.getDirectory()</script>`) {
		t.Error("destructured storage missed")
	}
	if !has(`<script>const{storage:st}=navigator;st.getDirectory()</script>`) {
		t.Error("renamed destructured storage missed")
	}
	if has(`<script>s.getDirectory();const s=navigator.storage;</script>`) {
		t.Error("use before alias flagged")
	}
	if has(`<script>let s=navigator.storage;s=other;s.getDirectory()</script>`) {
		t.Error("use after reassignment flagged")
	}
	if has(`<script>const s=other.storage;s.getDirectory()</script>`) {
		t.Error("unrelated storage flagged")
	}
	if !has(`<div a='x'['>']></div><script>navigator.storage.getDirectory()</script>`) {
		t.Error("stray > in attribute text lost the real script")
	}
}
