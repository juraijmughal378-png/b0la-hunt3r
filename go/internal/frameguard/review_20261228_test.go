package frameguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave G audit: browsers recover from a
// missing-whitespace-between-attributes parse error, so
// an attribute glued to the previous quoted value is a
// real attribute; plus empty/credential identity hygiene.
func TestReview20261228(t *testing.T) {
	ex := func(id, body string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: "GET",
			URL: "https://a.test/dash", Status: 200, ResponseBody: body}
	}
	// src glued to the previous quoted value still frames.
	entries := Analyze([]models.Exchange{ex("alice",
		`<iframe title="t"src="https://widget.test/x"></iframe>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginUnsandboxed {
		t.Errorf("glued src attribute evaded: %+v", entries)
	}
	// sandbox glued to the src value still sandboxes
	// (escape combo, not unsandboxed; empty sandbox is
	// the restrictive shape).
	entries = Analyze([]models.Exchange{ex("alice",
		`<iframe src="https://widget.test/x"sandbox="allow-scripts allow-same-origin"></iframe>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSandboxEscapeCombo {
		t.Errorf("glued sandbox attribute evaded: %+v", entries)
	}
	entries = Analyze([]models.Exchange{ex("alice",
		`<iframe src='https://widget.test/x'sandbox=''></iframe>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSandboxed {
		t.Errorf("glued empty sandbox evaded: %+v", entries)
	}
	// Controls: a src spelled inside a quoted value or as
	// data-src is inert, and ordinary spaced attributes
	// still judge.
	entries = Analyze([]models.Exchange{ex("alice",
		`<iframe title=" src=https://widget.test/x "></iframe>`)})
	if len(entries) != 0 {
		t.Errorf("quoted src lookalike invented a frame: %+v", entries)
	}
	entries = Analyze([]models.Exchange{ex("alice",
		`<iframe data-src="https://widget.test/x"></iframe>`)})
	if len(entries) != 0 {
		t.Errorf("data-src invented a frame: %+v", entries)
	}
	entries = Analyze([]models.Exchange{ex("alice",
		`<iframe src="https://widget.test/x" sandbox=""></iframe>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSandboxed {
		t.Errorf("ordinary sandbox lost: %+v", entries)
	}
	// An unlabelled exchange records no identity, not an
	// empty-string identity.
	entries = Analyze([]models.Exchange{ex("",
		`<iframe src="https://widget.test/x"></iframe>`)})
	if len(entries) != 1 || len(entries[0].Identities) != 0 {
		t.Errorf("empty identity recorded: %+v", entries)
	}
	// A credential-prefixed identity must not print.
	entries = Analyze([]models.Exchange{ex("token-abcdefghij",
		`<iframe src="https://widget.test/x"></iframe>`)})
	if len(entries) != 1 ||
		strings.Contains(strings.Join(entries[0].Identities, ","), "abcdefghij") ||
		strings.Contains(entries[0].Detail(), "abcdefghij") {
		t.Errorf("credential-prefixed identity leaked: %+v", entries)
	}
}
