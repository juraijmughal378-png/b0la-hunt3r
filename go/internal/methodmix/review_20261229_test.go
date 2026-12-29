package methodmix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 (lane E): templateOf split the
// percent-decoded path, so %2F became a segment boundary
// and distinct routes merged into a fabricated verb
// asymmetry; route words sha256/base64 folded to {id}.
func TestReview20261229EncodedSeparatorNotBoundary(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://h.test/api/admin", 403),
		ex("HEAD", "https://h.test/api%2Fadmin", 200),
	})
	for _, e := range entries {
		if e.Verdict == VerdictAsymmetry {
			t.Fatalf("encoded separator merged routes: %+v", entries)
		}
	}
	if len(entries) != 1 || entries[0].Template != "/api%2Fadmin" {
		t.Fatalf("want the encoded route kept distinct, got %+v", entries)
	}
	// Positive control: same encoded route still pools.
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "https://h.test/api%2Fadmin", 403),
		ex("HEAD", "https://h.test/api%2fadmin", 200),
	}))
	if e.Verdict != VerdictAsymmetry {
		t.Fatalf("same encoded route control: %+v", e)
	}
}

func TestReview20261229RouteWordsNotIDs(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://h.test/hash/sha256", 403),
		ex("HEAD", "https://h.test/hash/base64", 200),
	})
	for _, e := range entries {
		if e.Verdict == VerdictAsymmetry || e.Template == "/hash/{id}" {
			t.Fatalf("route words folded to id: %+v", entries)
		}
	}
	// Positive control: a real short id still folds.
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "https://h.test/hash/abc123", 403),
		ex("HEAD", "https://h.test/hash/def456", 200),
	}))
	if e.Template != "/hash/{id}" || e.Verdict != VerdictAsymmetry {
		t.Fatalf("short id control: %+v", e)
	}
}
