package rebind

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReviewLabelsOriginAndMathField(t *testing.T) {
	// Secret/comma/dotless labels never print.
	for _, label := range []string{"whsec_abc123secret", "alice,bob", "alice@localhost"} {
		got := Analyze([]models.Exchange{
			{IdentityLabel: label, Method: "POST", URL: "https://app.example.test/notes", Status: 200,
				RequestBody: `{"project_id":"12345678"}`},
		})
		if len(got) != 1 || strings.Contains(got[0].Detail(), label) || strings.Contains(got[0].UsingIdentity, label) {
			t.Errorf("label %q leaked: %+v", label, got)
		}
	}
	// Math-bold field name is still a reference field.
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", URL: "https://app.example.test/notes", Status: 200,
			RequestBody: `{"𝐩𝐫𝐨𝐣𝐞𝐜𝐭_𝐢𝐝":"12345678"}`},
	})
	if len(got) != 1 {
		t.Errorf("math field evaded: %+v", got)
	}
	// Disclosure on one origin must not suppress binding on another.
	got = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "https://one.example.test/projects", Status: 200,
			ResponseBody: `{"project_id":"12345678"}`},
		{IdentityLabel: "alice", Method: "POST", URL: "https://two.example.test/notes", Status: 200,
			RequestBody: `{"project_id":"12345678"}`},
	})
	if len(got) != 1 {
		t.Errorf("cross-origin disclosure suppressed binding: %+v", got)
	}
	// Positive control: same-origin own disclosure suppresses.
	got = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "https://app.example.test/projects", Status: 200,
			ResponseBody: `{"project_id":"12345678"}`},
		{IdentityLabel: "alice", Method: "POST", URL: "https://app.example.test/notes", Status: 200,
			RequestBody: `{"project_id":"12345678"}`},
	})
	if len(got) != 0 {
		t.Errorf("control broken: %+v", got)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Method: "POST", Template: "/notes/whsec_abc123secret", Field: "whsec_abc123secret",
		Location: "body", SourceIdentity: "whsec_abc123secret", UsingIdentity: "alice",
		Hits: -2, Served: -1, Refused: 99, DistinctValues: -3, Verdict: VerdictCrossServed}
	d := e.Detail()
	if strings.Contains(d, "whsec_abc123secret") || strings.Contains(d, "-2") || strings.Contains(d, "-3") {
		t.Errorf("hand-built Detail leaked/inflated: %s", d)
	}
}
