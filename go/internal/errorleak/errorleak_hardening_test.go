package errorleak

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15 daily build. Contract under
// test (package doc): error bodies only (status >= 400),
// six specific leak categories, category names and counts
// only — body text is never copied into the inventory.

func TestHardeningStatusBoundaries(t *testing.T) {
	for _, status := range []int{-1, 0, 200, 301, 399} {
		entries := Analyze([]models.Exchange{
			ex("http://lab/api/x", status, "Traceback (most recent call last):"),
		})
		if len(entries) != 0 {
			t.Errorf("status %d: entries = %+v, want none", status, entries)
		}
	}
	for _, status := range []int{400, 401, 403, 404, 422, 429, 500, 503, 599} {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", status, `{"error":"nope"}`),
		}))
		if e.ErrorHits != 1 || len(e.Statuses) != 1 || e.Statuses[0] != status {
			t.Errorf("status %d: entry = %+v", status, e)
		}
	}
}

func TestHardeningAllCategories(t *testing.T) {
	cases := []struct {
		category string
		bodies   []string
	}{
		{CategoryStackTrace, []string{
			"Traceback (most recent call last):",
			"at com.example.App.main(App.java:42)",
			"at handler (/srv/app/index.js:10:5)",
			"Stack trace: #0 main()",
			"goroutine 7 [running]:",
			"Fatal error: Uncaught Error on line 9",
		}},
		{CategorySQLError, []string{
			"You have an error in your SQL syntax near 'x'",
			"ORA-00942: table or view does not exist",
			"ER_NO_SUCH_TABLE: Table 'db.t' doesn't exist",
			"SQLSTATE[42S02]: Base table not found",
			`relation "users" does not exist`,
			`column "users.email" does not exist`,
			"sqlite3.OperationalError: no such table: t",
		}},
		{CategoryFilePath, []string{
			"error in /var/www/app/db.php:42",
			"error in /home/deploy/app/main.py:7",
			`C:\inetpub\wwwroot\app\config.php`,
			"Warning in /srv/app/index.php on line 12",
		}},
		{CategoryInternalHost, []string{
			"could not connect to 192.168.1.20:3306",
			"connection refused by 172.16.0.5",
			"connect ECONNREFUSED 10.1.2.3:6379",
			"dial db-primary.internal:5432 failed",
			"dial cache.corp:11211 failed",
		}},
		{CategoryFrameworkDebug, []string{
			"You're seeing this error because you have DEBUG = True",
			"Werkzeug Debugger",
			"Whoops, looks like something went wrong",
			"ActionController::RoutingError",
			"Whitelabel Error Page",
		}},
		{CategoryVersionBanner, []string{
			"nginx/1.24.0",
			"Apache Tomcat/9.0.1",
			"PHP/8.2.1",
			"Powered by ASP.NET 4.0",
			"Server at lab.example Port 8080",
		}},
	}
	for _, tc := range cases {
		for _, body := range tc.bodies {
			e := only(t, Analyze([]models.Exchange{ex("http://lab/api/x", 500, body)}))
			if e.Categories[tc.category] != 1 || e.Verdict != VerdictLeak || e.LeakHits != 1 {
				t.Errorf("%s body %q: entry = %+v", tc.category, body, e)
			}
		}
	}
}

func TestHardeningGenericWordsAndNearMissesQuiet(t *testing.T) {
	bodies := []string{
		`{"error":"trace id abc","message":"internal error"}`,
		`{"error":"database error, please retry"}`,
		"ORA-1234 short code",
		"could not connect to 8.8.8.8:53",
		"could not connect to 172.32.0.5:5432",
		"host db.internal is down",
		"Apache is a fine server",
		"version 1.2.3 of the API",
		"file not found: report.pdf",
		"",
		"   ",
	}
	for _, body := range bodies {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/x", 500, body)}))
		if e.Verdict != VerdictGeneric || e.LeakHits != 0 || len(e.Categories) != 0 {
			t.Errorf("body %q: entry = %+v, want generic", body, e)
		}
	}
}

func TestHardeningCountingSemantics(t *testing.T) {
	// Two patterns of one category in one body count once
	// for that category; a second category in the same
	// body counts separately; LeakHits counts bodies.
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/x/1", 500, "Traceback (most recent call last): goroutine 3 [running]: nginx/1.24.0"),
		ex("http://lab/api/x/2", 502, "Traceback (most recent call last):"),
		ex("http://lab/api/x/3", 500, `{"error":"generic"}`),
		ex("http://lab/api/x/4", 500, `{"error":"generic"}`),
	}))
	if e.ErrorHits != 4 || e.LeakHits != 2 {
		t.Fatalf("hits = %d leak %d, want 4/2: %+v", e.ErrorHits, e.LeakHits, e)
	}
	if e.Categories[CategoryStackTrace] != 2 || e.Categories[CategoryVersionBanner] != 1 {
		t.Fatalf("categories = %v", e.Categories)
	}
	if !reflect.DeepEqual(e.Statuses, []int{500, 502}) {
		t.Fatalf("statuses = %v, want sorted deduped [500 502]", e.Statuses)
	}
	if e.Template != "/api/x/{id}" {
		t.Fatalf("template = %q", e.Template)
	}
}

func TestHardeningBodyTextNeverRecorded(t *testing.T) {
	secret := "s3cr3t-value-xyz"
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/x", 500, "Traceback (most recent call last): password="+secret),
	}))
	rendered := fmt.Sprintf("%+v %s", e, e.Detail())
	if strings.Contains(rendered, secret) || strings.Contains(rendered, "Traceback") {
		t.Fatalf("body text leaked into inventory: %s", rendered)
	}
}

func TestHardeningTemplateHygiene(t *testing.T) {
	cases := []struct{ url, want string }{
		{"http://lab/api/users/42?token=abc123secret#frag", "/api/users/{id}"},
		{"http://user:pass123@lab/api/users/550e8400-e29b-41d4-a716-446655440000", "/api/users/{id}"},
		{"http://lab/api/wallets/wallet-abcdef-123", "/api/wallets/{id}"},
		{"http://lab/api/reset/Ab3dEf6hIjKlMnOpQrStUvWxYz012345", "/api/reset/{redacted}"},
		{"http://lab/", "/"},
		{"http://lab", "/"},
		{"://bad url", "/"},
	}
	for _, tc := range cases {
		e := only(t, Analyze([]models.Exchange{ex(tc.url, 500, `{"error":"x"}`)}))
		if e.Template != tc.want {
			t.Errorf("url %q template = %q, want %q", tc.url, e.Template, tc.want)
		}
		if strings.Contains(e.Template, "secret") || strings.Contains(e.Template, "pass123") {
			t.Errorf("url %q template leaks credential: %q", tc.url, e.Template)
		}
	}
}

func TestHardeningDeterministicAndImmutable(t *testing.T) {
	input := []models.Exchange{
		ex("http://lab/b/1", 500, "goroutine 1 [running]:"),
		ex("http://lab/a/1", 404, `{"error":"not found"}`),
		ex("http://lab/b/2", 503, "nginx/1.24.0"),
		ex("http://lab/a/2", 500, `{"error":"oops"}`),
	}
	snapshot := append([]models.Exchange{}, input...)
	first := Analyze(input)
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
	reversed := []models.Exchange{input[3], input[2], input[1], input[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", got, first)
	}
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatal("input mutated")
	}
	// Mutating a returned entry must not poison re-runs.
	first[0].Categories[CategoryStackTrace] = 999
	first[0].Statuses[0] = 999
	again := Analyze(input)
	if again[0].Categories[CategoryStackTrace] == 999 || again[0].Statuses[0] == 999 {
		t.Fatal("returned entry aliases shared state")
	}
	// Leak severity first regardless of template order.
	if again[0].Verdict != VerdictLeak || again[1].Verdict != VerdictGeneric {
		t.Fatalf("order = %+v", again)
	}
}

func TestHardeningEmptyAndHostileBodies(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("nil input = %#v, want non-nil empty", entries)
	}
	if entries := Analyze([]models.Exchange{}); entries == nil || len(entries) != 0 {
		t.Fatalf("empty input = %#v, want non-nil empty", entries)
	}
	// Invalid UTF-8 and a large body must not panic.
	big := strings.Repeat("x", 1<<18) + " Traceback (most recent call last):"
	hostile := Analyze([]models.Exchange{
		ex("http://lab/api/x", 500, "\xff\xfe\x00 binary \x80"),
		ex("http://lab/api/y", 500, big),
	})
	if len(hostile) != 2 {
		t.Fatalf("hostile bodies entries = %+v, want 2", hostile)
	}
	entries := Analyze([]models.Exchange{ex("http://lab/api/y", 500, big)})
	if entries[0].Categories[CategoryStackTrace] != 1 {
		t.Fatalf("large body entry = %+v", entries[0])
	}
}

func TestHardeningDetailCategoriesSorted(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/x", 500, "nginx/1.24.0 Traceback (most recent call last): ORA-00942"),
	}))
	detail := e.Detail()
	si := strings.Index(detail, CategorySQLError)
	ti := strings.Index(detail, CategoryStackTrace)
	vi := strings.Index(detail, CategoryVersionBanner)
	if si < 0 || ti < 0 || vi < 0 || !(si < ti && ti < vi) {
		t.Fatalf("detail categories not sorted: %q", detail)
	}
	if !strings.Contains(detail, "1 of 1 error(s)") {
		t.Fatalf("detail counts wrong: %q", detail)
	}
}
