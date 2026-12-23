package errorleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane Z adversarial review (2026-12-23): credential
// shapes in path segments printed as template, loopback
// internal hosts missed, lone frame/panic/exception
// shapes missed, percent-decode poisoned by a stray %,
// JSON-doubled backslashes hiding framework signatures.
func TestLaneZCredentialSegmentRedacted(t *testing.T) {
	shapes := []string{
		"AKIA" + strings.Repeat("Z", 16),
		"whsec_" + strings.Repeat("z", 20),
		"sk-" + strings.Repeat("z", 20),
		"npm_" + strings.Repeat("z", 36),
	}
	for _, shape := range shapes {
		entries := Analyze([]models.Exchange{
			ex("https://api.example.test/users/"+shape, 500, "nginx/1.24.0")})
		for _, e := range entries {
			if strings.Contains(e.Template, shape) ||
				strings.Contains(e.Detail(), shape) {
				t.Errorf("shape %s... printed: %+v %q",
					shape[:6], e, e.Detail())
			}
		}
		hand := Entry{Template: "/users/" + shape, ErrorHits: 1,
			LeakHits: 1, Verdict: VerdictLeak,
			Categories: map[string]int{CategoryStackTrace: 1}}
		if strings.Contains(hand.Detail(), shape) {
			t.Errorf("hand-built detail printed shape %s...: %q",
				shape[:6], hand.Detail())
		}
	}
}

func TestLaneZLeakShapes(t *testing.T) {
	cases := []struct{ body, category string }{
		{"could not connect to 127.0.0.1:5432", CategoryInternalHost},
		{"upstream localhost:8080 unavailable", CategoryInternalHost},
		{"dial tcp [::1]:5432: connect: connection refused", CategoryInternalHost},
		{`File "/srv/app/main.py", line 42, in handler`, CategoryStackTrace},
		{"panic: runtime error: index out of range [5] with length 3", CategoryStackTrace},
		{"java.lang.NullPointerException: Cannot invoke method", CategoryStackTrace},
		{"duplicate key value violates unique constraint \"users_pkey\"", CategorySQLError},
		{"Warning: include(/var/www/html/config.php): failed to open stream", CategoryFilePath},
		{`{"error":"Symfony\\Component\\HttpKernel\\Exception"}`, CategoryFrameworkDebug},
		{"Traceback%20(most%20recent%20call%20last)%3A 100% broken", CategoryStackTrace},
	}
	for _, tc := range cases {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, tc.body)}))
		if e.Categories[tc.category] != 1 || e.Verdict != VerdictLeak {
			t.Errorf("body %q: categories %v, want %s",
				tc.body, e.Categories, tc.category)
		}
	}
	// Controls stay generic.
	for _, body := range []string{
		"could not connect to 8.8.8.8:53",
		"upstream example.com:443 unavailable",
		"panic at the disco: doors at 8",
		`C:\app\readme`,
		"/app/help",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, body)}))
		if e.Verdict != VerdictGeneric || len(e.Categories) != 0 {
			t.Errorf("benign body %q flagged %+v", body, e)
		}
	}
}
