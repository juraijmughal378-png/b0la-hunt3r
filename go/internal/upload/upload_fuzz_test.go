package upload

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyzeNeverLeaksFilename(f *testing.F) {
	f.Add("shell.php", 200)
	f.Add("../../etc/passwd", 200)
	f.Fuzz(func(t *testing.T, name string, status int) {
		body := `{"filename":"` + strings.ReplaceAll(name, `"`, "") + `"}`
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", URL: "http://lab.example.test/api/upload", Status: status, RequestBody: body},
		})
		for _, e := range entries {
			if name != "" && strings.Contains(e.Detail(), "shell") {
				t.Fatalf("filename leaked: %s", e.Detail())
			}
		}
	})
}
