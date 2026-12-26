package zombieapi

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: disguised version/host/header/body
// spellings, identity leakage, hand-built Detail claims.

func TestReviewDisguisedVersionAndHost(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/𝐯𝟏/users/1", 200, "{}"),
		ex("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "https://api.example.test/𝐯𝟐/users/1", 200, "{}"),
		ex("whsec_abc123secret", "GET", "https://api.example.test/v2/users/2", 200, "{}"),
		ex("alice@localhost", "GET", "https://api.example.test/v2/users/3", 200, "{}"),
		ex("password=hunter2secret", "GET", "https://api.example.test/v2/users/4", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed {
		t.Fatalf("entries=%+v, want old-version served", entries)
	}
	joined := strings.Join(entries[0].Identities, ",") + "|" +
		strings.Join(entries[0].Methods, ",") + "|" + entries[0].Detail()
	for _, leak := range []string{"whsec_", "alice@localhost", "hunter2secret", "𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓"} {
		if strings.Contains(joined, leak) {
			t.Errorf("leak %q in %s", leak, joined)
		}
	}
	n := 0
	for _, id := range entries[0].Identities {
		if id == "alice" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("identities=%v, want alice once", entries[0].Identities)
	}
	// Math-bold staging label is a non-prod host.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://𝐬𝐭𝐚𝐠𝐢𝐧𝐠.example.test/users/1", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/users/1", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictNonProdHost {
		t.Errorf("math staging: %+v", entries)
	}
	// Positive control: single current version, no verdict.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v2/users/1", 200, "{}"),
	})
	if len(entries) != 0 {
		t.Errorf("control: %+v", entries)
	}
}

func TestReviewDisguisedDeprecation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exHeaders("alice", "GET", "https://api.example.test/users/1", 200,
			[]models.HeaderRecord{{Name: "𝐃𝐞𝐩𝐫𝐞𝐜𝐚𝐭𝐢𝐨𝐧", Present: true}}),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDeprecatedServed {
		t.Errorf("math header: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/users/1", 200, `{"𝐝𝐞𝐩𝐫𝐞𝐜𝐚𝐭𝐞𝐝":true}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDeprecatedServed {
		t.Errorf("math body key: %+v", entries)
	}
	// Positive control: deprecated:false is not evidence.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/users/1", 200, `{"deprecated":false}`),
	})
	if len(entries) != 0 {
		t.Errorf("control: %+v", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	for _, e := range []Entry{
		{Template: "/whsec_abc123secret", Verdict: VerdictOldVersionServed,
			Oldest: "v2", Newest: "v2", Hits: -2,
			Identities: []string{"alice", "alice", "whsec_abc123secret"},
			Methods:    []string{"GET", "GET"}, Statuses: []int{200, 200, 9999}},
		{Template: "/users", Verdict: VerdictNonProdHost, Hits: 1},
		{Template: "/users", Verdict: VerdictDeprecatedServed, Hits: 1},
	} {
		d := e.Detail()
		for _, bad := range []string{"whsec_", "-2", "9999", "still serves successes",
			"non-production host  as well", "deprecation evidence"} {
			if strings.Contains(d, bad) {
				t.Errorf("Detail contains %q: %s", bad, d)
			}
		}
		if strings.Count(d, "alice") > 1 {
			t.Errorf("duplicate identity: %s", d)
		}
	}
	// Positive control: genuine old-version entry claims.
	e := Entry{Template: "/users", Verdict: VerdictOldVersionServed,
		Oldest: "v1", Newest: "v2", Hits: 2, Methods: []string{"GET"},
		Identities: []string{"alice"}, Statuses: []int{200}}
	if d := e.Detail(); !strings.Contains(d, "still serves successes") {
		t.Errorf("control Detail: %s", d)
	}
}
