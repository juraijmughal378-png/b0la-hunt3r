package methodmix

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(method, url string, status int) models.Exchange {
	return models.Exchange{
		IdentityLabel: "alice",
		Method:        method,
		URL:           url,
		Status:        status,
		ResponseBody:  "{}",
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestVerbAsymmetry(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/admin/users/4", 401),
		ex("HEAD", "http://lab/admin/users/4", 200),
	}))
	if e.Verdict != VerdictAsymmetry {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestUnusualMethodOpen(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/api/documents/9", 200),
		ex("OPTIONS", "http://lab/api/documents/9", 200),
	}))
	if e.Verdict != VerdictOpen {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestUnusualMethodRefused(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("TRACE", "http://lab/api/documents/9", 405),
		ex("GET", "http://lab/api/documents/9", 200),
	}))
	if e.Verdict != VerdictRefused {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestStandardOnlyOmitted(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "http://lab/api/documents/9", 200),
		ex("DELETE", "http://lab/api/documents/9", 403),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNonStandardVerb(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("FOO", "http://lab/api/documents/9", 200),
		ex("GET", "http://lab/api/documents/9", 403),
	}))
	if e.Verdict != VerdictAsymmetry {
		t.Fatalf("entry = %+v", e)
	}
}

func TestMethodStats(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("HEAD", "http://lab/api/documents/9", 200),
		ex("HEAD", "http://lab/api/documents/10", 200),
		ex("GET", "http://lab/api/documents/9", 200),
	}))
	if e.Template != "/api/documents/{id}" {
		t.Fatalf("template = %s", e.Template)
	}
	for _, m := range e.Methods {
		if m.Method == "HEAD" && (m.Hits != 2 || m.Successes != 2 || !m.Unusual) {
			t.Fatalf("HEAD stat = %+v", m)
		}
	}
}

func TestSeveritySort(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("TRACE", "http://lab/aaa", 405),
		ex("OPTIONS", "http://lab/mmm", 200),
		ex("GET", "http://lab/zzz", 401),
		ex("HEAD", "http://lab/zzz", 200),
	})
	want := []string{VerdictAsymmetry, VerdictOpen, VerdictRefused}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, verdict := range want {
		if entries[i].Verdict != verdict {
			t.Fatalf("entries[%d].Verdict = %s, want %s", i, entries[i].Verdict, verdict)
		}
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailNamesMethod(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/admin", 401),
		ex("HEAD", "http://lab/admin", 200),
	}))
	if !strings.Contains(e.Detail(), "HEAD") {
		t.Fatalf("detail = %q", e.Detail())
	}
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := []models.Exchange{}
	for i := 0; i < 100; i++ {
		id := fmt.Sprint(i)
		exchanges = append(exchanges,
			ex("GET", "http://lab/api/documents/"+id, 200),
			ex("HEAD", "http://lab/api/documents/"+id, 200),
			ex("DELETE", "http://lab/api/documents/"+id, 403),
			ex("OPTIONS", "http://lab/api/orders/"+id, 200),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(exchanges)
	}
}
