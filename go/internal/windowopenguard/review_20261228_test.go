package windowopenguard

import (
	"reflect"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: aggregation was keyed by method,
// template and verdict only, so the same template served
// by two origins pooled into one entry — hits, identities
// and statuses from one origin were attributed to the
// other. Sibling guards scope aggregation to one origin.
// An empty identity label was also listed as an identity.
func TestReview20261228OriginScopedAggregation(t *testing.T) {
	body := `<script>window.open("https://partner.example.net/x")</script>`
	mk := func(label, rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET",
			Status: 200, URL: rawURL, ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "https://a.example.test/dashboard"),
		mk("bob", "https://b.example.test/dashboard"),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2 origin-scoped entries", entries)
	}
	for _, e := range entries {
		if e.Hits != 1 || len(e.Identities) != 1 ||
			e.Verdict != VerdictCrossOriginNoNoopener || !e.Loud {
			t.Errorf("pooled entry = %+v, want 1 hit, 1 identity, loud", e)
		}
	}

	// Positive control: the same origin still aggregates,
	// and an empty label lists no identity.
	entries = Analyze([]models.Exchange{
		mk("alice", "https://a.example.test/dashboard"),
		mk("", "https://a.example.test/dashboard"),
		mk("  ", "https://a.example.test/dashboard"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		!reflect.DeepEqual(entries[0].Identities, []string{"alice"}) {
		t.Fatalf("same-origin entries = %+v, want 1 entry, 3 hits, [alice]", entries)
	}

	// Positive controls: protected stays quiet, cross-origin
	// without noopener stays loud.
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/dashboard",
		`<script>window.open("https://partner.example.net/x","_blank","noopener")</script>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictProtected || entries[0].Loud {
		t.Fatalf("protected control = %+v, want quiet protected", entries)
	}
}
