package methodoverride

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening (2026-12-12 extra): every Detail
// sentence, template collapsing, HEAD/header shapes and
// non-tunnel _method values pinned directly.

func TestDetailEveryVerdict(t *testing.T) {
	for _, verdict := range []string{
		VerdictMutatingTunnel, VerdictHeaderOnSafe,
		VerdictHeaderOnPost, VerdictSafeTunnel, VerdictRefused,
	} {
		e := Entry{
			Template: "/orders/{id}", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Carriers: []string{"_method"}, Targets: []string{"DELETE"},
		}
		if d := e.Detail(); !strings.Contains(d, "/orders/{id}") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}

func TestTemplateCollapsing(t *testing.T) {
	cases := map[string]string{
		"https://api.example.test/orders/42":                                   "/orders/{id}",
		"https://api.example.test/orders/550e8400-e29b-41d4-a716-446655440000": "/orders/{id}",
		"https://api.example.test/orders/507f1f77bcf86cd799439011":             "/orders/{id}",
		"https://api.example.test/orders;jsessionid=ABC":                       "/orders",
		"https://api.example.test/":                                            "/",
		"://bad":                                                               "/",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestHeadHeaderAndPostTarget(t *testing.T) {
	hdr := []models.HeaderRecord{{Name: "x-http-method", Present: true}}
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "HEAD", Status: 200,
			URL: "https://api.example.test/orders/42", RequestHeaders: hdr},
		// _method=POST through POST itself is a no-op.
		// (Through GET it is a non-safe tunnel — see the
		// hardening tests, which corrected the old pin.)
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/orders?_method=POST"},
		// Mutating tunnel on a mutating outer verb is not
		// tunnelling past verb controls.
		{IdentityLabel: "alice", Method: "DELETE", Status: 200,
			URL: "https://api.example.test/orders/42?_method=PUT"},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHeaderOnSafe {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSortTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/b?_method=DELETE"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/b?_method=DELETE"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/a?_method=DELETE"},
		{IdentityLabel: "alice", Method: "GET", Status: 403,
			URL: "https://api.example.test/a?_method=DELETE"},
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Template != "/a" || entries[1].Template != "/b" ||
		entries[2].Method != "POST" || entries[3].Verdict != VerdictRefused {
		t.Fatalf("sort = %+v", entries)
	}
}

// Round 2: sort verdict tiebreak on one template.
func TestSortVerdictTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders/42?_method=DELETE"},
		{IdentityLabel: "alice", Method: "GET", Status: 403,
			URL: "https://api.example.test/orders/42?_method=DELETE"},
	})
	if len(entries) != 2 || !entries[0].Loud || entries[1].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}
