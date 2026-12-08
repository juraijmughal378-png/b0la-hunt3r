package errorleak

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(url string, status int, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: "alice",
		Method:        "GET",
		URL:           url,
		Status:        status,
		ResponseBody:  body,
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestStackTraceLeak(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/users/4", 500, "Traceback (most recent call last):\n  File \"/opt/app/views.py\", line 42"),
	}))
	if e.Verdict != VerdictLeak || e.Categories[CategoryStackTrace] != 1 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestSQLErrorLeak(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/invoices/9", 500, `{"error":"ER_PARSE_ERROR: You have an error in your SQL syntax near '' AND customer_id = 4471'"}`),
	}))
	if e.Categories[CategorySQLError] != 1 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestFilePathLeak(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/report", 500, "Fatal error: Uncaught Error in /var/www/app/includes/db.php on line 42"),
	}))
	if e.Categories[CategoryFilePath] != 1 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestInternalHostLeak(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/search", 503, `{"error":"could not connect to 10.0.3.14:5432"}`),
	}))
	if e.Categories[CategoryInternalHost] != 1 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestVersionBannerLeak(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/missing", 404, "<html><body>Not Found<hr>Apache/2.4.49 (Unix) Server at lab Port 80</body></html>"),
	}))
	if e.Categories[CategoryVersionBanner] != 1 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestGenericError(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/users/4", 404, `{"error":"not found","request_id":"abc-123"}`),
		ex("http://lab/api/users/5", 403, `{"error":"forbidden"}`),
	}))
	if e.Verdict != VerdictGeneric || e.ErrorHits != 2 || e.Template != "/api/users/{id}" {
		t.Fatalf("entry = %+v", e)
	}
}

func TestSuccessBodiesIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("http://lab/api/docs", 200, "Traceback (most recent call last): example in documentation"),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSeveritySort(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("http://lab/aaa", 404, `{"error":"not found"}`),
		ex("http://lab/zzz", 500, "goroutine 12 [running]:"),
	})
	if len(entries) != 2 || entries[0].Verdict != VerdictLeak || entries[1].Verdict != VerdictGeneric {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailNamesCategories(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/users/4", 500, "Traceback (most recent call last):"),
	}))
	if !strings.Contains(e.Detail(), CategoryStackTrace) {
		t.Fatalf("detail = %q", e.Detail())
	}
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := []models.Exchange{}
	for i := 0; i < 100; i++ {
		id := fmt.Sprint(i)
		exchanges = append(exchanges,
			ex("http://lab/api/users/"+id, 500, "Traceback (most recent call last): File \"/opt/app/x.py\""),
			ex("http://lab/api/orders/"+id, 404, `{"error":"not found"}`),
			ex("http://lab/api/documents/"+id, 200, `{"id":1}`),
			ex("http://lab/api/search", 503, `{"error":"could not connect to 10.0.3.14:5432"}`),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(exchanges)
	}
}
