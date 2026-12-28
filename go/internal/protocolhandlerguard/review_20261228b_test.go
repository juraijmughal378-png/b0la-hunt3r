package protocolhandlerguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A parenthesised literal scheme is still a proven
// literal: ('mail'+'to') registers for the built-in
// scheme exactly as 'mailto' does.
func TestReview28bParenthesisedScheme(t *testing.T) {
	body := `<script>navigator.registerProtocolHandler(('mail'+'to'),'https://app.example/h?u=%s')</script>`
	found := false
	for _, e := range Analyze([]models.Exchange{ex("https://app.example/x", body)}) {
		if e.Verdict == VerdictBuiltinScheme && e.Loud {
			found = true
		}
	}
	if !found {
		t.Fatalf("parenthesised builtin scheme not loud")
	}
	// Positive control: a parenthesised web+ scheme
	// stays quiet.
	body = `<script>navigator.registerProtocolHandler(('web+demo'),'https://app.example/h?u=%s')</script>`
	for _, e := range Analyze([]models.Exchange{ex("https://app.example/x", body)}) {
		if e.Loud {
			t.Fatalf("web+ scheme marked loud: %+v", e)
		}
	}
}
