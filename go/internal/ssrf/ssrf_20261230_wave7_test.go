package ssrf

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 7 2026-12-30 (lane AU): a percent-encoded secret
// in the method field must not print, however it was
// spelled; the decoded spelling judges like the plain
// one (sibling of the wave 6 identity fix). A method
// that is only an escape names no verb and may drop
// the exchange entirely — either way nothing leaks.
func TestWave7PercentEncodedSecretMethodRedacted(t *testing.T) {
	encoded := []string{
		"%73" + "k-" + "live-" + "zz9",   // %73 = s
		"sk%2D" + "live-" + "zz9",        // %2D = -
		"%2573" + "k-" + "live-" + "zz9", // double-encoded s
		"a%40b.test",                     // %40 = @ (email)
		"token%3Dzz9",                    // %3D = = (credential pair)
	}
	for _, method := range encoded {
		entries := Analyze([]models.Exchange{
			exchange("alice", method, "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		})
		for _, entry := range entries {
			joined := entry.Method + " " + entry.Detail()
			if strings.Contains(strings.ToUpper(joined), "ZZ9") || strings.Contains(joined, "%40") ||
				strings.Contains(joined, "%3D") {
				t.Errorf("method %q leaked encoded value: %q", method, joined)
			}
		}
	}
	// Positive controls: ordinary methods still print.
	for _, method := range []string{"POST", "GET"} {
		entries := Analyze([]models.Exchange{
			exchange("alice", method, "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		})
		if len(entries) != 1 || entries[0].Method != method {
			t.Errorf("control method %q: %+v", method, entries)
		}
	}
}

// Wave 7 2026-12-30 (lane AU): a fullwidth secret
// identity slipped the raw prefix checks — foldDisguised-
// Letters was only applied after percent-decoding, never
// to the label as spelled — and printed verbatim. The
// folded spelling must judge like the plain one.
func TestWave7FullwidthSecretIdentityRedacted(t *testing.T) {
	fullwidth := []string{
		"ｓｋ－ｌｉｖｅ－zz9", // sk-live-zz9
		"ａ＠ｂ.test",    // a@b.test (email)
		"ｔｏｋｅｎ＝zz9",   // token=zz9 (credential pair)
		"ａｌｉｃｅ，ｂｏｂ",   // alice,bob (forged list)
	}
	for _, id := range fullwidth {
		entries := Analyze([]models.Exchange{
			exchange(id, "GET", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		})
		if len(entries) != 1 {
			t.Fatalf("identity %q: entries = %+v, want one", id, entries)
		}
		joined := strings.Join(entries[0].Identities, ",") + " " + entries[0].Detail()
		if strings.Contains(joined, "zz9") || strings.Contains(joined, "＠") ||
			strings.Contains(joined, "＝") || strings.Contains(joined, "，") {
			t.Errorf("identity %q leaked fullwidth value: %q", id, joined)
		}
	}
	// Positive controls: ordinary identities, plain and
	// fullwidth, still print as spelled.
	for _, id := range []string{"alice", "ａｌｉｃｅ"} {
		entries := Analyze([]models.Exchange{
			exchange(id, "GET", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		})
		if len(entries) != 1 || len(entries[0].Identities) != 1 ||
			entries[0].Identities[0] != id {
			t.Errorf("control identity %q: %+v", id, entries)
		}
	}
}
