package ssrf

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyzeNeverLeaksDestination(f *testing.F) {
	f.Add("http://169.254.169.254/latest/meta-data/", 200)
	f.Fuzz(func(t *testing.T, dest string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: status,
				URL: "http://lab.example.test/api/fetch?url=" + dest},
		})
		for _, e := range entries {
			if strings.Contains(e.Detail(), "169.254") {
				t.Fatalf("destination leaked: %s", e.Detail())
			}
		}
	})
}
