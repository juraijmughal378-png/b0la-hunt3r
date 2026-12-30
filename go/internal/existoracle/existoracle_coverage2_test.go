package existoracle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. StatusCounts
// was exported but never called (0%); truncate's long-body
// branch and EndpointTemplate's unparseable-URL branch were
// untested; Detail's cross-class-false branch was untested.
func TestStatusCountsSorted(t *testing.T) {
	a := TemplateAnalysis{Statuses: map[int]int{404: 2, 403: 1, 500: 1}}
	got := a.StatusCounts()
	want := [][2]int{{403, 1}, {404, 2}, {500, 1}}
	if len(got) != len(want) {
		t.Fatalf("StatusCounts = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("StatusCounts[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestStatusCountsEmpty(t *testing.T) {
	a := TemplateAnalysis{Statuses: map[int]int{}}
	if got := a.StatusCounts(); len(got) != 0 {
		t.Fatalf("StatusCounts on empty = %v", got)
	}
}

func TestEndpointTemplateUnparseableAndEmpty(t *testing.T) {
	if got := EndpointTemplate("get", "://bad url"); got != "GET /" {
		t.Fatalf("unparseable URL = %q, want GET /", got)
	}
	if got := EndpointTemplate("GET", "https://api.example.test"); got != "GET /" {
		t.Fatalf("pathless URL = %q, want GET /", got)
	}
	if got := EndpointTemplate("get", "https://api.example.test/v1/orders/1043/items"); got != "GET /v1/orders/{id}/items" {
		t.Fatalf("id collapse = %q", got)
	}
}

func TestDetailAllVerdicts(t *testing.T) {
	cases := []struct {
		analysis TemplateAnalysis
		contains string
	}{
		{TemplateAnalysis{Template: "GET /api/things/{id}", Verdict: VerdictStatusSplit, CrossClassSplit: true, ErrorCount: 2, Statuses: map[int]int{403: 1, 404: 1}}, "differ across the two classes"},
		{TemplateAnalysis{Template: "GET /api/things/{id}", Verdict: VerdictStatusSplit, CrossClassSplit: false, ErrorCount: 2, Statuses: map[int]int{403: 1, 404: 1}}, "collapsing the statuses to one code would close it"},
		{TemplateAnalysis{Template: "GET /api/things/{id}", Verdict: VerdictBodySplit, BodySplit: true, ErrorCount: 2}, "distinguishable error bodies"},
		{TemplateAnalysis{Template: "GET /api/things/{id}", Verdict: VerdictNoSplit, ErrorCount: 2}, "no split in the recorded errors"},
		{TemplateAnalysis{Template: "GET /api/things/{id}", Verdict: VerdictInconclusive, ErrorCount: 1}, "too few to compare"},
	}
	for _, tc := range cases {
		if got := tc.analysis.Detail(); !strings.Contains(got, tc.contains) {
			t.Errorf("Detail(%s, cross=%v) = %q, want it to contain %q",
				tc.analysis.Verdict, tc.analysis.CrossClassSplit, got, tc.contains)
		}
	}
}

func TestTruncateLongBody(t *testing.T) {
	// A >200-char error body must be truncated to 200 chars
	// plus the ellipsis marker, via distinctBodies' path.
	long := strings.Repeat("x", 500)
	got := distinctBodies([]string{long})
	if len(got) != 1 {
		t.Fatalf("distinctBodies = %d entries, want 1", len(got))
	}
	if len(got[0]) != 200+len("…") {
		t.Fatalf("truncated body length = %d, want %d", len(got[0]), 200+len("…"))
	}
	if !strings.HasSuffix(got[0], "…") {
		t.Fatalf("truncated body does not end with ellipsis: %q", got[0][:10])
	}
}

func TestAnalyzeLongErrorBodyTruncated(t *testing.T) {
	// "x" is not hex, so differ.NormalizeBody leaves the
	// 500-char body intact and truncate() must cut it.
	// (An all-hex body would be masked to "<hex>" first —
	// that is differ's job, not this module's.)
	long := strings.Repeat("x", 500)
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "https://api.example.test/v1/things/42", Status: 403, ResponseBody: long},
		{IdentityLabel: "alice", Method: "GET", URL: "https://api.example.test/v1/things/43", Status: 403, ResponseBody: long},
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if len(entries[0].Bodies403) != 1 || len(entries[0].Bodies403[0]) != 200+len("…") {
		t.Fatalf("Bodies403 = %v", entries[0].Bodies403)
	}
}
