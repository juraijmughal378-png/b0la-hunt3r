package jslib

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave Z (2026-12-28): browsers collapse extra slashes
// after a special scheme (or a protocol-relative //)
// into the authority, so the library-looking text is
// the host and the path is "/" — nothing is loaded.
// Keeping the surplus slashes as path text flagged a
// host mention as an outdated library.
func TestReview20261228bExtraSlashAuthorityQuiet(t *testing.T) {
	for _, src := range []string{
		"https:////jquery-1.0.0.min.js",
		"https:///jquery-1.0.0.min.js",
		`https:\\\\jquery-1.0.0.min.js`,
		"////jquery-1.0.0.min.js",
		"///jquery-1.0.0.min.js",
		"//jquery-1.0.0.min.js",
	} {
		if entries := Analyze([]models.Exchange{page(script(src))}); len(entries) != 0 {
			t.Fatalf("src %q: library is the host, must stay quiet: %+v", src, entries)
		}
	}
	// Positive controls: extra slashes before a real
	// host still load the library in the path.
	for _, src := range []string{
		"https:////cdn.example.test/jquery-1.0.0.min.js",
		"////cdn.example.test/jquery-1.0.0.min.js",
		"https://cdn.example.test/jquery-1.0.0.min.js",
	} {
		entries := Analyze([]models.Exchange{page(script(src))})
		if len(entries) != 1 || !entries[0].Loud ||
			len(entries[0].Libraries) != 1 || entries[0].Libraries[0] != "jquery@1.0.0" {
			t.Fatalf("src %q must still flag loud: %+v", src, entries)
		}
	}
}
