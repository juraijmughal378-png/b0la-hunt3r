package mutation

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 16C regression: round-1 Mutate had no replayable
// -shape gate, so a header/body ID swap carried a
// TRACE/CONNECT method, a file:// or credential-bearing
// URL, or an unparseable URL straight into the replay
// plan — shapes every round-2 planner refuses via
// operatorBase (wave 9C). Mutate now fails closed the
// same way; a clean recording (lower-case verb
// normalised, as round 2 does) still swaps.
func TestWave16CMutateRefusesUnplannableRecording(t *testing.T) {
	base := models.Exchange{
		Method:      "GET",
		URL:         "https://lab.test/api/users/42",
		RequestBody: `{"id":42}`,
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Present: true, Value: "application/json"},
			{Name: "X-Object-Id", Present: true, Value: "42"},
		},
	}
	for name, mutate := range map[string]func(*models.Exchange){
		"trace":          func(e *models.Exchange) { e.Method = "TRACE" },
		"connect":        func(e *models.Exchange) { e.Method = "CONNECT" },
		"control method": func(e *models.Exchange) { e.Method = "GET\r\nX-Evil: 1" },
		"empty method":   func(e *models.Exchange) { e.Method = "" },
		"file scheme":    func(e *models.Exchange) { e.URL = "file:///etc/42" },
		"javascript":     func(e *models.Exchange) { e.URL = "javascript:42" },
		"protocol-relative": func(e *models.Exchange) {
			e.URL = "//lab.test/api/users/42"
		},
		"userinfo": func(e *models.Exchange) {
			e.URL = "https://user:pass@lab.test/api/users/42"
		},
		"backslash authority": func(e *models.Exchange) {
			e.URL = `https://lab.test\@evil.test/api/users/42`
		},
		"space in URL":   func(e *models.Exchange) { e.URL = "https://lab.test/api/users/42 x" },
		"invalid escape": func(e *models.Exchange) { e.URL = "https://lab.test/api/users/%" },
		"relative URL":   func(e *models.Exchange) { e.URL = "/api/users/42" },
		"empty URL":      func(e *models.Exchange) { e.URL = "" },
		"bad port":       func(e *models.Exchange) { e.URL = "https://lab.test:99999/api/users/42" },
		"header-only ID, bad URL": func(e *models.Exchange) {
			e.URL = "%"
			e.RequestBody = "0"
		},
	} {
		ex := base
		mutate(&ex)
		if got := Mutate(ex, "42", "99"); got != nil {
			t.Errorf("%s: Mutate = %+v, want nil", name, got)
		}
		if got := MutateWithOptions(ex, "42", "99",
			Options{IncludeTypeConfusion: true}); got != nil {
			t.Errorf("%s: MutateWithOptions = %+v, want nil", name, got)
		}
	}
	// Clean recordings still swap; a lower-case recorded
	// verb is normalised, never carried raw.
	for _, method := range []string{"GET", "get", " GET "} {
		ex := base
		ex.Method = method
		got := Mutate(ex, "42", "99")
		if len(got) == 0 {
			t.Fatalf("method %q: no mutations, want swaps", method)
		}
		for _, m := range got {
			if m.Method != "GET" || !planURLSafe(m.URL) {
				t.Errorf("method %q: mutation not replayable: %+v", method, m)
			}
		}
	}
}
