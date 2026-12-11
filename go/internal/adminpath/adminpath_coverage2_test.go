package adminpath

import (
	"strings"
	"testing"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Detail's refused and
// inconclusive sentences and routeOf's unparseable
// URL.
func TestDetailEveryVerdict(t *testing.T) {
	cases := []struct {
		route Route
		want  string
	}{
		{Route{Template: "/api/admin/users", Segment: "admin", Verdict: VerdictOpen, Successes: 2, Identities: []string{"alice", "bob"}},
			"served 2 success(es) to alice, bob with no refusal ever observed"},
		{Route{Template: "/api/admin/users", Segment: "admin", Verdict: VerdictRefused, Refusals: 1},
			"refused 1 time(s) — some check exists on the route"},
		{Route{Template: "/api/admin/users", Segment: "admin", Verdict: VerdictInconclusive},
			"showed neither success nor refusal — the recordings say nothing about its role check"},
	}
	for _, tc := range cases {
		if got := tc.route.Detail(); !strings.Contains(got, tc.want) {
			t.Errorf("Detail(%s) = %q, want %q", tc.route.Verdict, got, tc.want)
		}
	}
}

func TestRouteOfUnparseable(t *testing.T) {
	if template, segment := routeOf("://bad url"); template != "/" || segment != "" {
		t.Fatalf("unparseable = %q, %q", template, segment)
	}
}
