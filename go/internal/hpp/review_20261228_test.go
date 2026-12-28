package hpp

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: redirect_uri (the OAuth navigation
// parameter) duplicated with different values stayed
// quiet inventory — the boundary-suffix list knew url
// but not uri.
func TestReview20261228RedirectURILoud(t *testing.T) {
	for _, name := range []string{"redirect_uri", "callbackUri", "return_uri"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/a?"+name+"=aaa&"+name+"=bbb", 200, ""),
		})
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("%s duplicated stayed quiet: %+v", name, entries)
		}
	}
	// Positive controls: uri as a mere substring, and an
	// ordinary name, stay quiet.
	for _, name := range []string{"curious", "colour"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/a?"+name+"=aaa&"+name+"=bbb", 200, ""),
		})
		if len(entries) != 1 || entries[0].Loud {
			t.Fatalf("%s must stay quiet: %+v", name, entries)
		}
	}
}

// Review 2026-12-28: a credential pair glued into a
// parameter name with spaces around the separator, and a
// dotless-email parameter name, printed verbatim; a
// comma/space identity forged or split identities.
func TestReview20261228ParamAndIdentityLeaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://api.example.test/v1/a?password%20%3D%20hunter2x=1&password%20%3D%20hunter2x=2",
			200, ""),
		ex("alice", "GET",
			"https://api.example.test/v1/b?alice%40localhost=1&alice%40localhost=2",
			200, ""),
	})
	for _, e := range entries {
		if strings.Contains(e.Param, "hunter2x") ||
			strings.Contains(e.Param, "alice@localhost") ||
			strings.Contains(e.Detail(), "hunter2x") {
			t.Fatalf("credential/email param name leaked: %+v / %q", e, e.Detail())
		}
	}
	entries = Analyze([]models.Exchange{
		ex("alice,bob", "GET", "https://api.example.test/v1/a?id=1&id=2", 200, ""),
		ex("alice bob", "GET", "https://api.example.test/v1/a?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/a?id=1&id=2", 200, ""),
	})
	if len(entries) != 1 {
		t.Fatalf("identity spellings split entry: %+v", entries)
	}
	for _, id := range entries[0].Identities {
		if strings.Contains(id, "alice,bob") || strings.Contains(id, " ") {
			t.Fatalf("identity forged/split in list: %+v", entries[0])
		}
	}
	// Positive control: a genuine security duplicate is
	// still loud and named.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/a?id=1&id=2", 200, ""),
	})
	if len(entries) != 1 || !entries[0].Loud || entries[0].Param != "id" {
		t.Fatalf("positive control broken: %+v", entries)
	}
}

// Review 2026-12-28: repeated Content-Type records were
// judged by the first alone, so a form body declared by
// the second record was never parsed; hand-built Detail
// printed a negative MaxCopies and bogus statuses.
func TestReview20261228RepeatedContentTypeAndDetail(t *testing.T) {
	e := ex("alice", "POST", "https://api.example.test/v1/a", 200, "id=1&id=2")
	e.RequestHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/plain"},
		{Name: "content-type", Present: true, Value: "application/x-www-form-urlencoded"},
	}
	entries := Analyze([]models.Exchange{e})
	if len(entries) != 1 || !entries[0].Loud || entries[0].Source != SourceBody {
		t.Fatalf("second content-type record ignored: %+v", entries)
	}
	// Positive control: text/plain alone still suppresses
	// form inference.
	e.RequestHeaders = e.RequestHeaders[:1]
	if entries := Analyze([]models.Exchange{e}); len(entries) != 0 {
		t.Fatalf("text/plain body inferred as form: %+v", entries)
	}
	hand := Entry{Verdict: VerdictDuplicated, Param: "colour", Source: SourceQuery,
		MaxCopies: -4, Hits: 1, Identities: []string{"alice"},
		Statuses: []int{200, 200, 99999, -1}}
	d := hand.Detail()
	if strings.Contains(d, "-4") || strings.Contains(d, "99999") ||
		strings.Contains(d, "-1") || strings.Count(d, "200") != 1 {
		t.Fatalf("hand-built detail inflated: %q", d)
	}
}
