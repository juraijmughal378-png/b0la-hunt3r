package protocolhandlerguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/x", "<script>navigator.registerProtocolHandler('web+demo','https://app.example.test/h?u=%s')</script>")
	f.Add("http://app.example.test/x", "")
	f.Add("", "garbage")
	f.Fuzz(func(t *testing.T, url, body string) {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET", Status: 200, URL: url, ResponseBody: body}})
		for _, e := range got {
			_ = e.Detail()
			if e.Hits <= 0 {
				t.Errorf("non-positive hits: %+v", e)
			}
		}
	})
}
