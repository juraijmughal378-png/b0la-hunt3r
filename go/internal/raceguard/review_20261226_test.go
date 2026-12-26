package raceguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(identity, method, url string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status, RequestBody: "{}"}
}

func TestReviewLabelsAndMathFold(t *testing.T) {
	for _, label := range []string{"whsec_abc123secret", "npm_abc123secret", "alice,bob", "alice@localhost", "password=hunter2x"} {
		got := Analyze([]models.Exchange{reviewEx(label, "POST", "https://app.example.test/redeem", 200)})
		if len(got) != 1 {
			t.Fatalf("%q entries=%d", label, len(got))
		}
		if strings.Contains(got[0].Detail(), label) {
			t.Errorf("label %q printed: %s", label, got[0].Detail())
		}
	}
	// Math-bold method + segment + identity twin: duplicate success.
	got := Analyze([]models.Exchange{
		reviewEx("alice", "POST", "https://app.example.test/redeem", 200),
		reviewEx("𝐚𝐥𝐢𝐜𝐞", "𝐏𝐎𝐒𝐓", "https://app.example.test/𝐫𝐞𝐝𝐞𝐞𝐦", 200),
	})
	found := false
	for _, e := range got {
		if e.Verdict == VerdictDuplicateSuccess {
			found = true
		}
	}
	if !found {
		t.Errorf("math twin hid duplicate success: %+v", got)
	}
}

func TestReviewSegmentsAndHandBuiltDetail(t *testing.T) {
	for _, seg := range []string{"usr_41", "42.json", "doc-9"} {
		got := Analyze([]models.Exchange{reviewEx("alice", "POST", "https://app.example.test/redeem/"+seg, 200)})
		if len(got) == 1 && strings.Contains(got[0].Template, seg) {
			t.Errorf("segment %q printed: %s", seg, got[0].Template)
		}
	}
	e := Entry{Template: "/redeem", Method: "POST", Verdict: VerdictDuplicateSuccess, Loud: true,
		Identities: []string{"alice", "alice"}, Hits: -2, Successes: 0, MaxDuplicates: 1, Statuses: []int{403, 403, 99999}}
	d := e.Detail()
	if strings.Contains(d, "served 2xx up to 1") || strings.Contains(d, "-2") || strings.Contains(d, "99999") || strings.Count(d, "alice") != 1 {
		t.Errorf("hand-built Detail claimed refuted duplicate: %s", d)
	}
	e2 := Entry{Verdict: VerdictRefusedOnly, Hits: 1, Successes: 1, Statuses: []int{200}, Identities: []string{"alice"}}
	if strings.Contains(e2.Detail(), "only refused") {
		t.Errorf("refused claim beside 200: %s", e2.Detail())
	}
}
