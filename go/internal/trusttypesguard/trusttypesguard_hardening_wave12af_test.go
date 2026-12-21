package trusttypesguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave12 AF: abrupt/bang comment closings swallowed a
// real meta policy, invalid trusted-types tokens posed
// as a named allowlist, and identity labels could carry
// ANSI/control bytes into Detail.
func TestWave12AFAbruptComments(t *testing.T) {
	meta := `<meta http-equiv="Content-Security-Policy" content="trusted-types *">`
	for name, prefix := range map[string]string{
		"abrupt":  "<!-->",
		"abrupt2": "<!--->",
		"bang":    "<!-- x --!>",
		"normal":  "<!-- x -->",
	} {
		body := `<html><head>` + prefix + meta + `</head></html>`
		got := Analyze([]models.Exchange{page("https://app.example.test/x", body)})
		by := verdicts(got)
		if e, ok := by[VerdictWildcardPolicy]; !ok || !e.Loud {
			t.Errorf("%s: got %+v, want loud wildcard", name, got)
		}
	}
	// A meta inside a real comment stays inert.
	body := `<html><head><!-- ` + meta + ` --></head><body>x</body></html>`
	got := Analyze([]models.Exchange{page("https://app.example.test/x", body)})
	if _, ok := verdicts(got)[VerdictWildcardPolicy]; ok {
		t.Errorf("commented meta flagged: %+v", got)
	}
}

func TestWave12AFPolicyTokenGrammar(t *testing.T) {
	cases := []struct {
		policy, verdict, shape string
		loud                   bool
	}{
		{"trusted-types !!!", VerdictPolicyOnly, "meta:trusted-types:empty", false},
		{"trusted-types *X", VerdictPolicyOnly, "meta:trusted-types:empty", false},
		{"trusted-types 'none'X", VerdictPolicyOnly, "meta:trusted-types:empty", false},
		{"trusted-types foo!", VerdictPolicyOnly, "meta:trusted-types:empty", false},
		{"trusted-types 'none' app", VerdictPolicyOnly, "meta:trusted-types:named", false},
		{"trusted-types app 'none'", VerdictPolicyOnly, "meta:trusted-types:named", false},
		{"trusted-types 'none' 'allow-duplicates'", VerdictPolicyOnly, "meta:trusted-types:empty", false},
		{"trusted-types 'none' *", VerdictWildcardPolicy, "meta:trusted-types:wildcard", true},
		{"trusted-types app-policy_1/#=@.%", VerdictPolicyOnly, "meta:trusted-types:named", false},
		{"trusted-types 'none'", VerdictPolicyOnly, "meta:trusted-types:none", false},
	}
	for _, c := range cases {
		got := Analyze([]models.Exchange{metaPage(c.policy)})
		if len(got) != 1 || got[0].Verdict != c.verdict ||
			got[0].Loud != c.loud || len(got[0].Shapes) != 1 ||
			got[0].Shapes[0] != c.shape {
			t.Errorf("%s: got %+v, want %s %s loud=%v",
				c.policy, got, c.verdict, c.shape, c.loud)
		}
	}
	// An invalid-token list is an empty (restrictive) list:
	// beside a wildcard in another enforcing policy it
	// neutralises the wildcard, as an empty list does.
	body := `<html><head>` +
		`<meta http-equiv="Content-Security-Policy" content="trusted-types *">` +
		`<meta http-equiv="Content-Security-Policy" content="trusted-types !!!">` +
		`</head></html>`
	got := Analyze([]models.Exchange{page("https://app.example.test/x", body)})
	for _, e := range got {
		if e.Loud {
			t.Errorf("neutralised wildcard loud: %+v", got)
		}
	}
}

func TestWave12AFIdentityMethodCleaning(t *testing.T) {
	mk := func(label, method string) models.Exchange {
		e := page("https://app.example.test/x", `<html><body>x</body></html>`)
		e.IdentityLabel = label
		e.Method = method
		e.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"}}
		return e
	}
	got := Analyze([]models.Exchange{
		mk("alice\x1b[2J\x00", "G\u200bET"),
		mk("alice", "GET"),
		mk("\ufeffbob\u200d", "get"),
	})
	if len(got) != 1 {
		t.Fatalf("got %+v, want one aggregated entry", got)
	}
	e := got[0]
	if e.Method != "GET" || e.Hits != 3 {
		t.Errorf("method/hits: %+v", e)
	}
	// The ESC is gone; its printable tail remains as text.
	if len(e.Identities) != 3 || e.Identities[0] != "alice" ||
		e.Identities[1] != "alice [2J" || e.Identities[2] != "bob" {
		t.Errorf("identities: %q", e.Identities)
	}
	if strings.ContainsAny(e.Detail(), "\x1b\x00\u200b\ufeff") {
		t.Errorf("detail carries control/invisible bytes: %q", e.Detail())
	}
}
