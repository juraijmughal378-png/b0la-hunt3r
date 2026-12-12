package injectmark

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening (2026-12-12 extra): every Detail
// sentence, every signature family, template collapsing
// and sort tiebreaks pinned directly.

func TestDetailEveryVerdict(t *testing.T) {
	for _, verdict := range []string{
		VerdictProbeError, VerdictSoftError,
		VerdictOperatorAccepted, VerdictProbeRefused,
	} {
		e := Entry{
			Template: "/search", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 2, Statuses: []int{200, 500},
			Families: []string{"sql"}, Probes: []string{"quote"},
		}
		if d := e.Detail(); !strings.Contains(d, "/search") || !strings.Contains(d, "alice") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}

func TestEverySignatureFamily(t *testing.T) {
	cases := map[string]string{
		"sql":      "ORA-01756: quoted string not properly terminated",
		"nosql":    "MongoError: E11000 duplicate key error",
		"ldap":     "javax.naming.directory.InvalidSearchFilterException: bad search filter",
		"xpath":    "Invalid XPath expression",
		"template": "freemarker.core.InvalidReferenceException",
	}
	for family, body := range cases {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL: "https://api.example.test/x", ResponseBody: body},
		})
		if len(entries) != 1 || len(entries[0].Families) != 1 ||
			entries[0].Families[0] != family {
			t.Fatalf("%s: entries = %+v", family, entries)
		}
	}
}

func TestTemplateCollapsing(t *testing.T) {
	cases := map[string]string{
		"https://api.example.test/users/42/orders":                            "/users/{id}/orders",
		"https://api.example.test/users/550e8400-e29b-41d4-a716-446655440000": "/users/{id}",
		"https://api.example.test/users/507f1f77bcf86cd799439011":             "/users/{id}",
		"https://api.example.test/account;jsessionid=ABC":                     "/account",
		"https://api.example.test/":                                           "/",
		"://bad":                                                              "/",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestSortTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/b", ResponseBody: "sqlstate 42P01"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/b", ResponseBody: "sqlstate 42P01"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/a", ResponseBody: "sqlstate 42P01"},
		{IdentityLabel: "alice", Method: "GET", Status: 400,
			URL: "https://api.example.test/a?q=' OR '1'='1"},
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	// Loud first (GET /a, GET /b, POST /b), quiet refused last.
	if entries[0].Template != "/a" || entries[1].Template != "/b" ||
		entries[2].Method != "POST" || entries[3].Verdict != VerdictProbeRefused {
		t.Fatalf("sort = %+v", entries)
	}
}

func TestOperatorKindsAndProbeKinds(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:          "https://api.example.test/find",
			RequestBody:  `{"age":{"$gt":0},"name":{"$regex":"^a"},"$where":"sleep(1)"}`,
			ResponseBody: `{"ok":true}`},
	})
	if len(entries) != 1 || len(entries[0].Probes) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	kinds := probeKinds(models.Exchange{
		URL: "https://api.example.test/x?q=1/*comment*/",
	})
	if len(kinds) != 1 || kinds[0] != "comment" {
		t.Fatalf("probeKinds = %v", kinds)
	}
}

// Round 2: sort verdict tiebreak on one template.
func TestSortVerdictTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/search",
			ResponseBody: "sqlstate 42P01"},
		{IdentityLabel: "alice", Method: "GET", Status: 400,
			URL: "https://api.example.test/search?q=' OR '1'='1"},
	})
	if len(entries) != 2 || !entries[0].Loud || entries[1].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}
