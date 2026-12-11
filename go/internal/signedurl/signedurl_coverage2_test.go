package signedurl

import (
	"math"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Detail's no-expiry, extended
// and default (short-lived) sentences, Analyze's
// same-URL dedupe, the sort's method/endpoint/param
// tiebreaks, observe's unparseable/hostless guard, the
// duplicate-parameter sort tiebreak, and the
// pre-1970-issue overflow guard.
func TestDetailEveryVerdict(t *testing.T) {
	cases := []struct {
		entry Entry
		want  string
	}{
		{Entry{Method: "GET", Endpoint: "https://b.example.test", Verdict: VerdictNoExpiry, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}, "no expiry parameter"},
		{Entry{Method: "GET", Endpoint: "https://b.example.test", Verdict: VerdictExtended, Param: "X-Amz-Expires", MaxLifetimeSeconds: 172800, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}, "over the 86400-second threshold"},
		{Entry{Method: "GET", Endpoint: "https://b.example.test", Verdict: VerdictShortLived, Param: "X-Amz-Expires", MaxLifetimeSeconds: 900, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}, "inventoried quiet"},
		{Entry{Method: "GET", Endpoint: "https://b.example.test", Verdict: VerdictUnjudgeable, Param: "Expires", Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}, "no issue time in the recording"},
	}
	for _, tc := range cases {
		if got := tc.entry.Detail(); !strings.Contains(got, tc.want) {
			t.Errorf("Detail(%s) = %q, want %q", tc.entry.Verdict, got, tc.want)
		}
	}
}

func TestAnalyzeDedupesRepeatedURLInBody(t *testing.T) {
	url := "https://bucket.example.test/private/f?X-Amz-Expires=2592000&X-Amz-Signature=x"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api/files/1/download", 200,
			`{"url":"`+url+`","again":"`+url+`"}`),
	})
	if len(entries) != 1 || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v, want one entry with 1 hit", entries)
	}
}

func TestAnalyzeSortTiebreaks(t *testing.T) {
	long := "X-Amz-Expires=2592000&X-Amz-Signature=x"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://b.example.test/o?"+long, 200, ""),
		ex("alice", "GET", "https://b.example.test/o?"+long, 200, ""),
		ex("alice", "GET", "https://a.example.test/o?X-Goog-Expires=2592000&X-Goog-Signature=x", 200, ""),
		ex("alice", "GET", "https://a.example.test/o?"+long, 200, ""),
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %d, want 4", len(entries))
	}
	// All long-lived (same rank): method, then
	// endpoint, then param name.
	want := []struct{ method, endpoint, param string }{
		{"GET", "https://a.example.test", "X-Amz-Expires"},
		{"GET", "https://a.example.test", "X-Goog-Expires"},
		{"GET", "https://b.example.test", "X-Amz-Expires"},
		{"POST", "https://b.example.test", "X-Amz-Expires"},
	}
	for i, w := range want {
		if entries[i].Method != w.method || entries[i].Endpoint != w.endpoint || entries[i].Param != w.param {
			t.Fatalf("entry %d = %s %s %s, want %s %s %s", i, entries[i].Method, entries[i].Endpoint, entries[i].Param, w.method, w.endpoint, w.param)
		}
	}
}

func TestObserveGuardsAndOverflow(t *testing.T) {
	if _, ok := observe("://bad url"); ok {
		t.Fatalf("unparseable URL must not be a presigned URL")
	}
	if _, ok := observe("https:///o?Signature=x"); ok {
		t.Fatalf("hostless URL must not be a presigned URL")
	}
	// Pre-1970 issue date (negative Unix) with a
	// MaxInt64 expiry: the subtraction would overflow,
	// so lifetime is clamped to MaxInt64.
	ob, ok := observe("https://b.example.test/o?X-Amz-Date=19600102T000000Z&Expires=9223372036854775807&Signature=x")
	if !ok || !ob.proven || ob.lifetime != math.MaxInt64 {
		t.Fatalf("overflow case = %+v, %v", ob, ok)
	}
	// Two values for one duration parameter: the sort's
	// value tiebreak runs, and the longest wins.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?X-Amz-Expires=900&X-Amz-Expires=2592000&X-Amz-Signature=x", 200, ""),
	})
	if len(entries) != 1 || entries[0].MaxLifetimeSeconds != 2592000 {
		t.Fatalf("entries = %+v, want lifetime 2592000", entries)
	}
}
