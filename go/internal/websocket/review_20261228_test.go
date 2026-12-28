package websocket

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: an inet_aton spelling is loopback
// only within browser part bounds — 127.999.999.999 is
// not a 127/8 address (non-final parts are single
// bytes, the final part fills the remaining bytes), so
// plaintext ws to it must stay loud.
func TestReview20261228OutOfBoundsAtonNotLoopback(t *testing.T) {
	for _, rawURL := range []string{
		"ws://127.999.999.999/ws",
		"ws://127.1.2.999/ws",
		"ws://127.16777216/ws", // final part overflows 3 bytes
		"ws://127.256.0.1/ws",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", rawURL, 101)}))
		if e.Verdict != VerdictPlaintextWS {
			t.Errorf("%s verdict = %s, want plaintext_ws: %+v", rawURL, e.Verdict, e)
		}
	}
	// Positive controls: in-bounds loopback spellings
	// stay quiet, a public host stays loud.
	for _, rawURL := range []string{
		"ws://127.1/ws",
		"ws://127.16777215/ws", // 127.255.255.255
		"ws://127.0.0.1/ws",
		"ws://2130706433/ws",
		"ws://0x7f000001/ws",
		"ws://0.0.0.0/ws",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", rawURL, 101)}))
		if e.Verdict == VerdictPlaintextWS {
			t.Errorf("%s flagged plaintext: %+v", rawURL, e)
		}
	}
	e := only(t, Analyze([]models.Exchange{ex("alice", "GET", "ws://128.0.0.1/ws", 101)}))
	if e.Verdict != VerdictPlaintextWS {
		t.Errorf("public host verdict = %s, want plaintext_ws", e.Verdict)
	}
}
