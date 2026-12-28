package websocket

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28d: token_id and the bare csrf/xsrf
// names carry credential material in a socket URL, but
// the sensitive list only had csrftoken and compounds
// ending in token — those URLs read as plain served.
// Lookalike names, an empty value, and the deliberate
// benign socket.io sid stay quiet.
func TestReview20261228dTokenIDAndCSRFParams(t *testing.T) {
	for _, name := range []string{"token_id", "csrf", "xsrf"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "wss://example.test/ws?"+name+"=abc123", 101)}))
		if e.Verdict != VerdictTokenInURL || len(e.TokenParams) != 1 {
			t.Errorf("param %s: %+v, want token_in_url with one param", name, e)
		}
	}
	// Positive controls: the classic token param still
	// fires, and benign names stay served.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://example.test/ws?token=abc123", 101)}))
	if e.Verdict != VerdictTokenInURL {
		t.Errorf("token control lost: %+v", e)
	}
	for _, rawURL := range []string{
		"wss://example.test/ws?id=abc123",
		"wss://example.test/ws?grid=abc123",
		"wss://example.test/ws?csrf=",
		"wss://chat.example.test/socket.io/?EIO=4&transport=polling&sid=abc123",
		"wss://example.test/ws",
	} {
		e = only(t, Analyze([]models.Exchange{ex("alice", "GET", rawURL, 101)}))
		if e.Verdict == VerdictTokenInURL {
			t.Errorf("%s flagged token_in_url: %+v", rawURL, e)
		}
	}
}
