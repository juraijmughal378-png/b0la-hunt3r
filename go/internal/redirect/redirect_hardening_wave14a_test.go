package redirect

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 14A: a single-slash special-scheme value naming a
// dotted host is authority-shaped whether or not a path
// follows it — "https:/evil.example" inventoried as
// relative while "https:/evil.example/x" was external,
// so the bare-host spelling hid from the inventory.
func TestWave14ASingleSlashBareHost(t *testing.T) {
	for _, value := range []string{
		"https:/evil.example",
		"http:/evil.example",
		"https:\\evil.example",
	} {
		shape, host := classifyValue(value, "app.example", "https")
		if shape != ShapeAbsoluteExternal || host != "evil.example" {
			t.Errorf("classifyValue(%q) = %q, %q; want external evil.example",
				value, shape, host)
		}
	}
	// A single-slash local path stays relative, dotted
	// file names included when a path follows.
	for _, value := range []string{"https:/dashboard", "https:/files/report.pdf"} {
		if shape, _ := classifyValue(value, "app.example", "https"); shape != ShapeRelative {
			t.Errorf("classifyValue(%q) = %q, want relative", value, shape)
		}
	}
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 302,
		URL: "https://app.example/login?next=https%3A%2Fevil.example",
	}})
	if len(entries) != 1 || entries[0].Verdict != VerdictExternalObserved {
		t.Fatalf("bare single-slash redirect not inventoried external: %+v", entries)
	}
}
