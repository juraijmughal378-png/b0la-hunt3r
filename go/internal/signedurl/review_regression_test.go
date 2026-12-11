package signedurl

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-8 self-review: observe() iterated a map of query
// parameters, so a URL carrying two duration-expiry
// parameters (or two spellings of one) got a
// nondeterministic param/lifetime. The longest proven
// lifetime must win deterministically.
func TestMultipleDurationParamsDeterministic(t *testing.T) {
	url := "https://bucket.example.test/o?X-Amz-Signature=s&X-Amz-Expires=60&expires_in=2592000&x_amz_expires=120"
	for i := 0; i < 50; i++ {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", url, 200, ""),
		})
		if len(entries) != 1 {
			t.Fatalf("entries = %d, want 1", len(entries))
		}
		if entries[0].MaxLifetimeSeconds != 2592000 ||
			entries[0].Verdict != VerdictLongLived {
			t.Fatalf("run %d: lifetime %d verdict %s, want longest proven 2592000 long-lived",
				i, entries[0].MaxLifetimeSeconds, entries[0].Verdict)
		}
	}
}

// Wave-8 self-review: an epoch expiry before the paired
// issue date produced a negative "proven" lifetime and a
// short-lived verdict. That is unjudgeable, not short.
func TestEpochBeforeIssueIsUnjudgeable(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://bucket.example.test/o?X-Amz-Signature=s&X-Amz-Date=20261210T000000Z&Expires=1000000000",
			200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable {
		t.Fatalf("entries = %+v, want one unjudgeable", entries)
	}
}
