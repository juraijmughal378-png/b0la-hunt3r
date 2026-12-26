package recovery

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(identity, method, url string, status int, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status, ResponseBody: resp}
}

func TestReviewLabelsMathAndTokenNames(t *testing.T) {
	for _, label := range []string{"whsec_abc123secret", "alice,bob", "alice@localhost", "password=hunter2x"} {
		got := Analyze([]models.Exchange{reviewEx(label, "GET", "https://app.example.test/reset", 200, "")})
		if len(got) != 1 || strings.Contains(got[0].Detail(), label) {
			t.Errorf("label %q leaked: %+v", label, got)
		}
	}
	// Math-bold segment/method/token param still judge.
	got := Analyze([]models.Exchange{reviewEx("alice", "𝐆𝐄𝐓", "https://app.example.test/𝐫𝐞𝐬𝐞𝐭?𝐭𝐨𝐤𝐞𝐧=abc12345", 200, "")})
	if len(got) != 1 || got[0].Verdict != VerdictResetTokenInURL {
		t.Errorf("math spelling evaded: %+v", got)
	}
	// Math-bold response field name.
	got = Analyze([]models.Exchange{reviewEx("alice", "POST", "https://app.example.test/reset", 200, `{"𝐫𝐞𝐬𝐞𝐭_𝐭𝐨𝐤𝐞𝐧":"abc12345"}`)})
	if len(got) != 1 || got[0].Verdict != VerdictResetTokenInResponse {
		t.Errorf("math field evaded: %+v", got)
	}
	// Secret-shaped host label never prints.
	got = Analyze([]models.Exchange{reviewEx("alice", "GET", "https://whsec_abc123secret.example.test/reset", 200, "")})
	if len(got) == 1 && strings.Contains(got[0].Endpoint, "whsec_abc123secret") {
		t.Errorf("host label leaked: %s", got[0].Endpoint)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Method: "GET", Endpoint: "whsec_abc123secret.example.test/reset", Verdict: VerdictServedCrossIdentity,
		Identities: []string{"alice"}, ServedTo: []string{"alice", "alice"}, Statuses: []int{404}, Hits: 1}
	d := e.Detail()
	if strings.Contains(d, "whsec_abc123secret") || strings.Contains(d, "2 identities") {
		t.Errorf("hand-built Detail claimed refuted cross-identity: %s", d)
	}
	e2 := Entry{Method: "GET", Endpoint: "/reset", Verdict: VerdictResetTokenInURL, TokenParams: nil, Statuses: []int{200}}
	if strings.Contains(e2.Detail(), "carries token parameter") {
		t.Errorf("token claim with no params: %s", e2.Detail())
	}
}
