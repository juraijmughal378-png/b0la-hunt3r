package pathnorm

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func pex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status}
}

// Panel review 2026-12-12: static-asset variant spellings
// stay quiet unless canonical-refused evidence exists.
func TestStaticAssetVariantQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		pex("alice", "GET", "https://cdn.example.test/images//logo.png", 200),
		pex("alice", "GET", "https://cdn.example.test/static/../static/app.js", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("static asset variant must be quiet: %+v", e)
		}
	}
	// Canonical refused for same identity promotes even an
	// asset-shaped path: that is an auth disagreement.
	entries = Analyze([]models.Exchange{
		pex("alice", "GET", "https://api.example.test/admin/report.pdf", 403),
		pex("alice", "GET", "https://api.example.test/admin//report.pdf", 200),
	})
	if len(entries) != 1 || !entries[0].Loud ||
		entries[0].Verdict != VerdictVariantServedCanonicalRefused {
		t.Fatalf("canonical-refused asset variant is loud: %+v", entries)
	}
}

// Encoded unreserved characters (%61dmin) are their own
// quiet shape; encoded dot keeps its own shape only.
func TestEncodedUnreservedShape(t *testing.T) {
	entries := Analyze([]models.Exchange{
		pex("alice", "GET", "https://api.example.test/%61dmin/users", 200),
	})
	if len(entries) != 1 || entries[0].Template != "/admin/users" {
		t.Fatalf("entries=%+v", entries)
	}
	found := false
	for _, sh := range entries[0].Shapes {
		if sh == ShapeEncodedUnreserved {
			found = true
		}
	}
	if !found || entries[0].Loud {
		t.Fatalf("encoded_unreserved quiet shape expected: %+v", entries[0])
	}
	entries = Analyze([]models.Exchange{
		pex("alice", "GET", "https://api.example.test/api/%2e%2e/admin", 200),
	})
	for _, e := range entries {
		for _, sh := range e.Shapes {
			if sh == ShapeEncodedUnreserved {
				t.Fatalf("encoded dot must not double-report: %+v", e)
			}
		}
	}
}
