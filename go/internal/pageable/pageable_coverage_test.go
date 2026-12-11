package pageable

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the Detail branches and listLength
// shapes the main tests only exercise implicitly.

func TestDetailDeepOffsetByPageNumber(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?page=150", 200, `[]`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	d := entries[0].Detail()
	if !strings.Contains(d, "page 150") {
		t.Fatalf("detail should name the page: %s", d)
	}
}

func TestDetailLargeBodyAndList(t *testing.T) {
	big := strings.Repeat("x", 100000)
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/report", 200, big),
		ex("alice", "GET", "https://api.example.test/v1/orders", 200,
			`[{"id":1},{"id":2},{"id":3},{"id":4},{"id":5},{"id":6},{"id":7},{"id":8},{"id":9},{"id":10}]`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if e.Verdict == VerdictLargeBody && !strings.Contains(e.Detail(), "100000") {
			t.Fatalf("large-body detail: %s", e.Detail())
		}
		if e.Verdict == VerdictListUnpaged && !strings.Contains(e.Detail(), "10 items") {
			t.Fatalf("list detail: %s", e.Detail())
		}
	}
}

func TestDetailUnknownVerdict(t *testing.T) {
	e := Entry{Template: "/x", Method: "GET", Verdict: "nope", Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(e.Detail(), "1 hit(s)") {
		t.Fatalf("fallback detail: %s", e.Detail())
	}
}

func TestListLengthShapes(t *testing.T) {
	cases := []struct {
		body string
		want int
	}{
		{`[]`, 0},
		{`[1,2,3]`, 3},
		{`{"items": [1,2], "other": [1,2,3,4]}`, 4},
		{`{"a": "not an array"}`, 0},
		{`42`, 0},
		{`"just a string"`, 0},
		{`{"nested": {"deep": [1]}}`, 0}, // only top-level arrays count
		{``, 0},
		{`   `, 0},
		{`{invalid json`, 0},
	}
	for _, c := range cases {
		if got := listLength(c.body); got != c.want {
			t.Errorf("listLength(%q) = %d, want %d", c.body, got, c.want)
		}
	}
}

func TestLargestIntParamEdges(t *testing.T) {
	// Multiple values for one parameter: the largest wins.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=10&limit=2500", 200, `[]`),
	})
	if len(entries) != 1 || entries[0].MaxPageSize != 2500 {
		t.Fatalf("entries=%+v", entries)
	}
	// A page-size parameter with an empty value is ignored.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=", 200, `[]`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries=%+v", entries)
	}
}
