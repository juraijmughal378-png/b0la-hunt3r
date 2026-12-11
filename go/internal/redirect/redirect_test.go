package redirect

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   body,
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

func TestExternalObserved(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?next=https://evil.example/fake", 302, ""),
	}))
	if e.Verdict != VerdictExternalObserved {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if strings.Join(e.ExternalHosts, ",") != "evil.example" {
		t.Fatalf("hosts = %v", e.ExternalHosts)
	}
}

func TestProtocolRelativeBypass(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?next=//evil.example/phish", 302, ""),
	}))
	if e.Shapes[ShapeProtocolRelative] != 1 || e.Verdict != VerdictExternalObserved {
		t.Fatalf("entry = %+v", e)
	}
}

func TestBackslashBypass(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", `http://lab/login?next=/\evil.example`, 200, ""),
	}))
	if e.Shapes[ShapeBackslash] != 1 || e.Verdict != VerdictExternalSent {
		t.Fatalf("entry = %+v", e)
	}
}

func TestRelativeOnly(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?next=/dashboard", 302, ""),
		ex("bob", "GET", "http://lab/login?next=/settings", 302, ""),
	}))
	if e.Verdict != VerdictRelativeOnly || e.Shapes[ShapeRelative] != 2 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestSameHostAbsolute(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?return_to=http://lab/home", 302, ""),
	}))
	if e.Shapes[ShapeAbsoluteSameHost] != 1 || e.Verdict != VerdictRelativeOnly {
		t.Fatalf("entry = %+v", e)
	}
}

func TestBodyRedirectParam(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/logout", 302, `{"returnUrl": "https://evil.example/"}`),
	}))
	if e.Location != LocationBody || e.Param != "returnUrl" || e.Verdict != VerdictExternalObserved {
		t.Fatalf("entry = %+v", e)
	}
}

func TestNonRedirectParamsIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/search?q=https://evil.example", 200, `{"comment": "https://evil.example"}`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestExternalSentNoRedirect(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/go?url=https://partner.example/page", 200, ""),
	}))
	if e.Verdict != VerdictExternalSent || e.Redirects != 0 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestSeveritySort(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/aaa?next=/home", 302, ""),
		ex("alice", "GET", "http://lab/mmm?next=https://evil.example", 200, ""),
		ex("alice", "GET", "http://lab/zzz?next=https://evil.example", 302, ""),
	})
	want := []string{VerdictExternalObserved, VerdictExternalSent, VerdictRelativeOnly}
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

func BenchmarkAnalyze(b *testing.B) {
	exchanges := []models.Exchange{}
	for i := 0; i < 100; i++ {
		id := fmt.Sprint(i)
		exchanges = append(exchanges,
			ex("alice", "GET", "http://lab/login?next=/dashboard", 302, ""),
			ex("bob", "GET", "http://lab/login?next=https://evil.example/"+id, 302, ""),
			ex("alice", "GET", "http://lab/api/documents/"+id, 200, ""),
			ex("bob", "POST", "http://lab/api/logout", 302, `{"returnUrl": "/home"}`),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(exchanges)
	}
}

// TestDetailCoversEveryVerdict: each verdict's Detail
// must state whether a 3xx followed and name the host.
func TestDetailCoversEveryVerdict(t *testing.T) {
	observed := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?next=https://evil.example.test/x", 302, ""),
	}))
	if d := observed.Detail(); !strings.Contains(d, "a 3xx followed") ||
		!strings.Contains(d, "evil.example.test") {
		t.Fatalf("observed detail: %s", d)
	}
	sent := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?next=https://evil.example.test/x", 200, ""),
	}))
	if d := sent.Detail(); !strings.Contains(d, "no 3xx followed") {
		t.Fatalf("sent detail: %s", d)
	}
	safe := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?next=/dashboard", 302, ""),
	}))
	if d := safe.Detail(); !strings.Contains(d, "safe shape") {
		t.Fatalf("safe detail: %s", d)
	}
}

// TestOtherAndEmptyShapesAreNotExternal: a bare word or
// empty redirect value is neither relative nor external.
func TestOtherAndEmptyShapesAreNotExternal(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?next=dashboard", 302, ""),
		ex("alice", "GET", "http://lab/logout?next=", 302, ""),
	})
	for _, e := range entries {
		if e.Verdict == VerdictExternalObserved || e.Verdict == VerdictExternalSent {
			t.Fatalf("non-external shape flagged external: %+v", e)
		}
		if len(e.ExternalHosts) != 0 {
			t.Fatalf("external hosts for other shape: %+v", e)
		}
	}
}
