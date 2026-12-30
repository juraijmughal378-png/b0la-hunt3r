package deserial

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 8 2026-12-30 (lane BD, lane AU residual): a
// fullwidth secret identity slipped the raw checks —
// foldExtraLetters folded fullwidth letters/digits but
// not fullwidth punctuation (－＠＝，), so sk－… never
// matched the sk- prefix and printed folded-but-readable.
// The folded spelling must judge like the plain one
// (sibling of the ssrf wave 7 identity fix).
func TestWave8FullwidthSecretIdentityRedacted(t *testing.T) {
	fullwidth := []string{
		"ｓｋ－ｌｉｖｅ－zz9", // sk-live-zz9
		"ａ＠ｂ.test",    // a@b.test (email)
		"ｔｏｋｅｎ＝zz9",   // token=<redacted> (credential pair)
		"ａｌｉｃｅ，ｂｏｂ",   // alice,bob (forged list)
	}
	for _, id := range fullwidth {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: id, Method: "POST",
			URL: "https://app.test/import", Status: 200,
			RequestBody: `O:8:"stdClass":0:{}`,
		}})
		if len(entries) != 1 {
			t.Fatalf("identity %q: entries = %+v, want one", id, entries)
		}
		joined := strings.Join(entries[0].Identities, ",") + " " + entries[0].Detail()
		if strings.Contains(joined, "zz9") || strings.Contains(joined, "＠") ||
			strings.Contains(joined, "＝") || strings.Contains(joined, "，") {
			t.Errorf("identity %q leaked fullwidth value: %q", id, joined)
		}
	}
	// Positive controls: ordinary identities still print,
	// fullwidth letters folding to the plain spelling.
	for _, id := range []string{"alice", "ａｌｉｃｅ"} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: id, Method: "POST",
			URL: "https://app.test/import", Status: 200,
			RequestBody: `O:8:"stdClass":0:{}`,
		}})
		if len(entries) != 1 || len(entries[0].Identities) != 1 ||
			entries[0].Identities[0] != "alice" {
			t.Errorf("control identity %q: %+v", id, entries)
		}
	}
}

// Wave 8 2026-12-30 (lane BD, lane AU residual): the
// fullwidth spelling of a secret method must not print
// either, and a benign fullwidth verb still aggregates
// with its plain spelling.
func TestWave8FullwidthSecretMethodRedacted(t *testing.T) {
	fullwidth := []string{
		"ｓｋ－ｌｉｖｅ－zz9", // sk-live-zz9
		"ａ＠ｂ.test",    // a@b.test (email)
		"ｔｏｋｅｎ＝zz9",   // token=<redacted> (credential pair)
	}
	for _, method := range fullwidth {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: method,
			URL: "https://app.test/import", Status: 200,
			RequestBody: `O:8:"stdClass":0:{}`,
		}})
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
	for _, method := range []string{"POST", "ＰＯＳＴ"} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: method,
			URL: "https://app.test/import", Status: 200,
			RequestBody: `O:8:"stdClass":0:{}`,
		}})
		if len(entries) != 1 || entries[0].Method != "POST" {
			t.Errorf("control method %q: %+v", method, entries)
		}
	}
}
