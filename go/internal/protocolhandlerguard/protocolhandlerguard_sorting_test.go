package protocolhandlerguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Sorting contract: loud first, then method, template,
// verdict — exercised with several groups at once.
func TestSortingContract(t *testing.T) {
	body := `<script>navigator.unregisterProtocolHandler('web+demo','https://app.example.test/h?u=%s')</script>`
	mk := func(method, url string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: method, Status: 200, URL: url, ResponseBody: body}
	}
	got := Analyze([]models.Exchange{
		mk("POST", "https://app.example.test/zeta"),
		mk("GET", "https://app.example.test/zeta"),
		mk("GET", "https://app.example.test/alpha"),
		mk("GET", "http://app.example.test/alpha"),
	})
	if len(got) < 3 {
		t.Fatalf("want several groups, got %+v", got)
	}
	if !got[0].Loud {
		t.Errorf("loud entry not first: %+v", got[0])
	}
	for i := 1; i < len(got); i++ {
		a, b := got[i-1], got[i]
		if a.Loud == b.Loud {
			if a.Method > b.Method ||
				(a.Method == b.Method && a.Template > b.Template) ||
				(a.Method == b.Method && a.Template == b.Template && a.Verdict > b.Verdict) {
				t.Errorf("out of order: %+v before %+v", a, b)
			}
		}
	}
}
