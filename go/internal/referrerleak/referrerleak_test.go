package referrerleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func TestSensitiveCrossOriginLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/reset?reset_token=FAKEVALUE",
			ResponseBody: `<script src="https://cdn.example.net/lib.js"></script>`},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveCrossOrigin || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "FAKEVALUE") {
		t.Fatalf("token value leaked: %s", entries[0].Detail())
	}
}

func TestSensitiveURLQuietAlone(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/account?sid=FAKEVALUE",
			ResponseBody: `<script src="/static/app.js"></script>`},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveURL || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestUnsafePolicyQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/dashboard",
			ResponseBody: `<meta name="referrer" content="unsafe-url">` +
				`<img src="https://img.example.net/p.png">`},
	})
	by := verdicts(entries)
	if e, ok := by[VerdictPolicyUnsafe]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCleanPageNoSignal(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/dashboard?page=2",
			ResponseBody: `<script src="https://cdn.example.net/lib.js"></script>`},
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailAndTemplate(t *testing.T) {
	for _, verdict := range []string{
		VerdictSensitiveCrossOrigin, VerdictSensitiveURL, VerdictPolicyUnsafe,
	} {
		e := Entry{Template: "/reset", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Params: []string{"reset_token"}, Hosts: []string{"cdn.example.net"}}
		if d := e.Detail(); !strings.Contains(d, "/reset") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42"); got != "/users/{id}" {
		t.Fatalf("templateOf = %q", got)
	}
}
