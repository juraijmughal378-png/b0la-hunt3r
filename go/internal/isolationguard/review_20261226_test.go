package isolationguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-10 review (2026-12-26).
func TestReview20261226Isolationguard(t *testing.T) {
	mk := func(label, method string, resp ...models.HeaderRecord) models.Exchange {
		resp = append(resp, hv("content-type", "text/html"))
		return models.Exchange{IdentityLabel: label, Method: method,
			URL: "https://app.example.test/dashboard", Status: 200,
			ResponseBody: "<html></html>", ResponseHeaders: resp}
	}
	coop := hv("cross-origin-opener-policy", "unsafe-none")
	entries := Analyze([]models.Exchange{
		mk("alice", "GET", coop), mk("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", coop)})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 1 {
		t.Errorf("math twin split: %+v", entries)
	}
	// Disguised header name/value still judged.
	for _, h := range []models.HeaderRecord{
		hv("ｃross-origin-opener-policy", "unsafe-none"),
		hv("cross-origin-opener-policy", "ｕnsafe-none"),
		hv("cross-origin-opener-policy", "𝐮𝐧𝐬𝐚𝐟𝐞-𝐧𝐨𝐧𝐞"),
	} {
		if got := Analyze([]models.Exchange{mk("alice", "GET", h)}); len(got) == 0 ||
			got[0].Verdict != VerdictCOOPUnsafeNone {
			t.Errorf("disguised COOP evaded: %+v -> %+v", h, got)
		}
	}
	// Disguised sensitive feature name still judged.
	pp := hv("permissions-policy", "𝐜amera=*")
	got := Analyze([]models.Exchange{mk("alice", "GET", pp)})
	found := false
	for _, e := range got {
		if e.Verdict == VerdictPermissionsWildcard {
			found = true
		}
	}
	if !found {
		t.Errorf("math feature evaded: %+v", got)
	}
	// Secret/comma labels never print.
	for _, label := range []string{"whsec_abc123secret", "sk_live_abc123secret",
		"alice,bob", "alice@localhost"} {
		for _, e := range Analyze([]models.Exchange{mk(label, "GET", coop)}) {
			joined := strings.Join(e.Identities, ",") + e.Detail()
			if strings.Contains(joined, "abc123secret") ||
				strings.Contains(joined, "alice,bob") ||
				strings.Contains(joined, "alice@localhost") {
				t.Errorf("label %q leaked: %s", label, joined)
			}
		}
	}
	d := Entry{Template: "/x", Method: "GET", Verdict: "bogus",
		Hits: -2, Statuses: []int{200, 200},
		Identities: []string{"alice", "alice"}}.Detail()
	if strings.Contains(d, "-2") || strings.Count(d, "200") > 1 ||
		strings.Contains(d, "good shape") {
		t.Errorf("hand-built Detail inflated/claimed: %s", d)
	}
	// Positive control.
	if len(entries) == 1 && entries[0].Verdict != VerdictCOOPUnsafeNone {
		t.Errorf("positive control lost: %+v", entries)
	}
}
