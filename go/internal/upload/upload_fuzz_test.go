package upload

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The filename stem is a unique marker: it must never
// reach Detail, whatever extension/path shape the
// fuzzer wraps around it. (Earlier substring assertions
// false-fired on extension categories — ".shell",
// "shel.shel0", "/" — fuzz findings 2026-12-13.)
func FuzzAnalyzeNeverLeaksFilename(f *testing.F) {
	f.Add("shell.php", 200)
	f.Add("../../etc/passwd", 200)
	f.Add(".shell", 200)
	f.Fuzz(func(t *testing.T, name string, status int) {
		const marker = "FUZZSTEMMARKER"
		filename := marker + strings.ReplaceAll(name, `"`, "")
		body := `{"filename":"` + filename + `"}`
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", URL: "http://lab.example.test/api/upload", Status: status, RequestBody: body},
		})
		for _, e := range entries {
			if strings.Contains(e.Detail(), marker) {
				t.Fatalf("filename leaked: %s", e.Detail())
			}
		}
	})
}
