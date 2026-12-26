package searchfilter

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: math-bold filter/search params and
// method evaded judgement, same path on two origins
// pooled, comma/email labels printed, ID-suffix segments
// printed, hand-built Detail inflated counts.

func TestReviewMathParamsJudge(t *testing.T) {
	ex := []models.Exchange{
		{Method: "GET", URL: "https://a.test/search?𝐟ilter[a][b][c]=1", Status: 200, IdentityLabel: "alice"},
		{Method: "𝐆𝐄𝐓", URL: "https://a.test/search?q=*", Status: 200, IdentityLabel: "alice"},
		{Method: "GET", URL: "https://a.test/search?𝐪=*", Status: 200, IdentityLabel: "alice"},
	}
	verdicts := map[string]bool{}
	for _, e := range Analyze(ex) {
		verdicts[e.Verdict] = true
	}
	if !verdicts[VerdictDeepFilter] || !verdicts[VerdictWildcard] {
		t.Errorf("math spellings evaded: %v", verdicts)
	}
}

func TestReviewOriginLabelTemplate(t *testing.T) {
	ex := []models.Exchange{
		{Method: "GET", URL: "https://a.test/usr_41/search?q=x", Status: 200, IdentityLabel: "alice,bob"},
		{Method: "GET", URL: "https://b.test/usr_41/search?q=x", Status: 200, IdentityLabel: "𝐚𝐥𝐢𝐜𝐞"},
		{Method: "GET", URL: "https://b.test/usr_41/search?q=x", Status: 200, IdentityLabel: "alice"},
	}
	entries := Analyze(ex)
	endpoints := 0
	for _, e := range entries {
		if e.Verdict == VerdictEndpoint {
			endpoints++
		}
		blob := e.Template + strings.Join(e.Identities, ",") + e.Detail()
		for _, leak := range []string{"alice,bob", "usr_41", "𝐚𝐥𝐢𝐜𝐞"} {
			if strings.Contains(blob, leak) {
				t.Errorf("leak %q in %+v", leak, e)
			}
		}
	}
	if endpoints != 2 {
		t.Errorf("want 2 origin-scoped endpoint entries, got %+v", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{Verdict: VerdictDeepFilter, MaxDepth: 99, Hits: -3,
		Identities: []string{"alice", "alice"}, Statuses: []int{200, 200, 99999}}.Detail()
	for _, bad := range []string{"-3", "alice, alice", "99999"} {
		if strings.Contains(d, bad) {
			t.Errorf("hand-built Detail %q contains %q", d, bad)
		}
	}
	// Depth below threshold must not claim deep filter.
	d = Entry{Verdict: VerdictDeepFilter, MaxDepth: 1, MaxFilters: 1, Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}.Detail()
	if strings.Contains(d, "nested 1 levels deep, served") {
		t.Errorf("below-threshold Detail claims: %s", d)
	}
	// Positive control.
	d = Entry{Verdict: VerdictDeepFilter, MaxDepth: 3, Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}.Detail()
	if !strings.Contains(d, "nested 3 levels deep") {
		t.Errorf("genuine Detail lost: %s", d)
	}
}
