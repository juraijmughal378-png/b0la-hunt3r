package errorleak

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: template secret echo (param-wrapped,
// matrix, glued credential segments), lookalike template
// splitting, hand-built Detail scrubbing, encoded/lookalike
// error bodies, real-world leak shapes, and FP near misses.
// Category names/counts only — secret values and body text
// must never reach the inventory.

func TestH19TemplateSecretSegmentsNeverPrinted(t *testing.T) {
	secrets := []string{
		"sk-live-9f8e7d6c5b4a3210",
		"abc123secretvalue",
		"hunter2secret",
		"ghp_1234567890abcdefghij",
	}
	urls := []string{
		"http://lab/api/reset/{sk-live-9f8e7d6c5b4a3210}",
		"http://lab/api/x;jsessionid=abc123secretvalue",
		"http://lab/api/password=hunter2secret",
		"http://lab/api/token:abc123secretvalue",
		"http://lab/api/alice-sk-live-9f8e7d6c5b4a3210",
		"http://lab/api/ghp_1234567890abcdefghij",
		"http://lab/api/reset/Ab3dEf6hIjKl%2FMnOpQrStUvWxYz0123",
	}
	for _, u := range urls {
		e := only(t, Analyze([]models.Exchange{ex(u, 500, `{"error":"x"}`)}))
		rendered := fmt.Sprintf("%+v %s", e, e.Detail())
		for _, secret := range secrets {
			if strings.Contains(rendered, secret) {
				t.Errorf("url %q leaked %q in %q", u, secret, rendered)
			}
		}
		if strings.Contains(rendered, "Ab3dEf6hIjKl") || strings.Contains(rendered, "MnOpQrStUvWx") {
			t.Errorf("url %q leaked encoded-slash token halves in %q", u, rendered)
		}
	}
	// Unbounded segment must not bloat the template.
	long := strings.Repeat("a", 500)
	e := only(t, Analyze([]models.Exchange{ex("http://lab/api/"+long, 500, `{"error":"x"}`)}))
	if len(e.Template) > 160 {
		t.Errorf("long segment template unbounded: %d chars", len(e.Template))
	}
	// Benign route structure survives.
	for url, want := range map[string]string{
		"http://lab/api/users/{userId}":   "/api/users/{userId}",
		"http://lab/api/password-reset":   "/api/password-reset",
		"http://lab/api/token-refresh":    "/api/token-refresh",
		"http://lab/api/session-settings": "/api/session-settings",
	} {
		e := only(t, Analyze([]models.Exchange{ex(url, 500, `{"error":"x"}`)}))
		if e.Template != want {
			t.Errorf("url %q template = %q, want %q", url, e.Template, want)
		}
	}
}

func TestH19TemplateLookalikeAggregation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("http://lab/api/projects", 500, `{"error":"x"}`),
		ex("http://lab/api/pro\u200bjects", 500, `{"error":"x"}`),
		ex("http://lab/api/pro\u202ejects", 500, `{"error":"x"}`),
		ex("http://lab/\uff41\uff50\uff49/projects", 500, `{"error":"x"}`),
		ex("http://lab/api/./projects", 500, `{"error":"x"}`),
		ex("http://lab/api/x/../projects", 500, `{"error":"x"}`),
		ex(`http://lab\api\projects`, 500, `{"error":"x"}`),
	})
	if len(entries) != 1 || entries[0].ErrorHits != 7 || entries[0].Template != "/api/projects" {
		t.Fatalf("lookalike spellings split: %+v", entries)
	}
	if strings.ContainsAny(entries[0].Template, "\u200b\u202e") {
		t.Fatalf("format chars in template %q", entries[0].Template)
	}
	// Genuinely different routes stay separate.
	entries = Analyze([]models.Exchange{
		ex("http://lab/api/projects", 500, `{"error":"x"}`),
		ex("http://lab/api/project", 500, `{"error":"x"}`),
	})
	if len(entries) != 2 {
		t.Fatalf("distinct routes merged: %+v", entries)
	}
}

func TestH19HandBuiltDetailScrubs(t *testing.T) {
	secret := "sk-live-9f8e7d6c5b4a3210"
	leak := Entry{
		Template:   "/api/reset/" + secret + "\u202eforged",
		Verdict:    VerdictLeak,
		Categories: map[string]int{CategoryStackTrace: 1, "ghp_1234567890abcdefghij": 1},
		LeakHits:   1, ErrorHits: 1,
	}
	generic := Entry{Template: "/api/password=hunter2secret", Verdict: VerdictGeneric, ErrorHits: 2}
	for _, detail := range []string{leak.Detail(), generic.Detail()} {
		for _, bad := range []string{secret, "ghp_1234567890abcdefghij", "hunter2secret", "\u202e"} {
			if strings.Contains(detail, bad) {
				t.Errorf("hand-built Detail leaked %q: %q", bad, detail)
			}
		}
	}
	if !strings.Contains(leak.Detail(), CategoryStackTrace) {
		t.Errorf("known category dropped from Detail: %q", leak.Detail())
	}
}

func TestH19EncodedAndLookalikeBodiesMatch(t *testing.T) {
	cases := []struct{ body, category string }{
		{"Trace\u200bback (most recent call last):", CategoryStackTrace},
		{"ORA\u200b-00942: table missing", CategorySQLError},
		{"\uff4e\uff47\uff49\uff4e\uff58\uff0f\uff11\uff0e\uff12\uff14\uff0e\uff10", CategoryVersionBanner}, // fullwidth nginx/1.24.0
		{`{"error":"nginx\/1.24.0"}`, CategoryVersionBanner},
		{"Traceback%20%28most%20recent%20call%20last%29%3A", CategoryStackTrace},
		{"Tr\u0430ceback (most recent call last):", CategoryStackTrace}, // Cyrillic а
	}
	for _, tc := range cases {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/x", 500, tc.body)}))
		if e.Categories[tc.category] != 1 || e.Verdict != VerdictLeak {
			t.Errorf("encoded/lookalike body %q: %+v, want %s", tc.body, e, tc.category)
		}
	}
}

func TestH19RealWorldLeakShapes(t *testing.T) {
	cases := []struct{ body, category string }{
		{"/app/app/controllers/users_controller.rb:42:in `show'", CategoryStackTrace},
		{"thread 'main' panicked at src/main.rs:2:5:\nindex out of bounds", CategoryStackTrace},
		{`at MyApp.Controllers.UsersController.Get() in C:\app\Controllers\UsersController.cs:line 42`, CategoryStackTrace},
		{`at handler (C:\app\src\index.js:10:5)`, CategoryStackTrace},
		{"Unknown column 'users.secret_col' in 'field list'", CategorySQLError},
		{"Table 'app.users' doesn't exist", CategorySQLError},
		{"Microsoft.Data.SqlClient.SqlException (0x80131904): Invalid column name 'secret'.", CategorySQLError},
		{"MongoServerError: E11000 duplicate key error collection: app.users", CategorySQLError},
		{"SQLSTATE 42P01: undefined table", CategorySQLError},
		{"Caused by: java.sql.SQLException: Access denied for user", CategorySQLError},
		{"error in /app/src/server.js:42", CategoryFilePath},
		{`error in C:\app\src\index.js:10`, CategoryFilePath},
		{"dial tcp 10.0.3.14:5432: i/o timeout", CategoryInternalHost},
		{"upstream 192.168.1.20:8080 unavailable", CategoryInternalHost},
		{"Server Error in '/' Application.", CategoryFrameworkDebug},
		{`Symfony\Component\HttpKernel\Exception\NotFoundHttpException`, CategoryFrameworkDebug},
		{"Node.js v18.17.0", CategoryVersionBanner},
		{"Werkzeug/2.3.7", CategoryVersionBanner},
		{"gunicorn/20.1.0", CategoryVersionBanner},
		{"Django/4.2.7", CategoryVersionBanner},
		{"Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.3761.0", CategoryVersionBanner},
	}
	for _, tc := range cases {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/x", 500, tc.body)}))
		if e.Categories[tc.category] != 1 || e.Verdict != VerdictLeak {
			t.Errorf("body %q: categories %v, want %s", tc.body, e.Categories, tc.category)
		}
	}
}

func TestH19FalsePositiveNearMissesQuiet(t *testing.T) {
	bodies := []string{
		"could not connect to 10.999.1.1:5432",
		"could not connect to 192.168.1.999:3306",
		"dial db.internal:99999 failed",
		"Node.js is required to run this tool",
		"Django is a web framework",
		"unknown column in the spreadsheet",
		"that table doesn't exist in this spreadsheet",
		"thread 'main' finished successfully",
		"Server Error",
		"/app/help",
		`C:\app\readme`,
		"nginx/1",
		"dial tcp 8.8.8.8:53: i/o timeout",
		"upstream example.com:443 unavailable",
	}
	for _, body := range bodies {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/x", 500, body)}))
		if e.Verdict != VerdictGeneric || len(e.Categories) != 0 {
			t.Errorf("benign body %q flagged %+v", body, e)
		}
	}
}
