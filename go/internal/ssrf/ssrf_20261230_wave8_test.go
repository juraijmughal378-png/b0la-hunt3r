package ssrf

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 8 2026-12-30 (lane BD, lane AU residual): a
// fullwidth secret method folded to the plain secret
// (ｓｋ－… -> SK-LIVE-…) and Analyze stored it verbatim
// in Entry.Method — Detail redacted it, the field did
// not. The stored method must judge like the displayed
// one (sibling of the wave 7 identity fix).
func TestWave8FullwidthSecretMethodRedacted(t *testing.T) {
	fullwidth := []string{
		"ｓｋ－ｌｉｖｅ－zz9", // sk-live-zz9
		"ｘｏｘｂ－zz9",    // xoxb-zz9
		"ａ＠ｂ.test",    // a@b.test (email)
		"ｔｏｋｅｎ＝zz9",   // token=<redacted> (credential pair)
	}
	for _, method := range fullwidth {
		entries := Analyze([]models.Exchange{
			exchange("alice", method, "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		})
		if len(entries) != 1 {
			t.Fatalf("method %q: entries = %+v, want one", method, entries)
		}
		joined := entries[0].Method + " " + entries[0].Detail()
		if strings.Contains(strings.ToUpper(joined), "ZZ9") ||
			strings.Contains(joined, "＠") || strings.Contains(joined, "＝") {
			t.Errorf("method %q leaked fullwidth value: %q", method, joined)
		}
	}
	// Positive controls: ordinary methods, plain and
	// fullwidth, still print as the plain verb.
	for _, method := range []string{"GET", "ＧＥＴ"} {
		entries := Analyze([]models.Exchange{
			exchange("alice", method, "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		})
		if len(entries) != 1 || entries[0].Method != "GET" {
			t.Errorf("control method %q: %+v", method, entries)
		}
	}
}
